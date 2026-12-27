//! Terminal session commands.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64;
use serde::Serialize;
use tauri::State;
use tauri::ipc::Channel;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::{Instant, timeout, timeout_at};
use tosh_core::{Auth, Data, Error, Host, new_id};
use tosh_ssh::{Credential, Event, Session, Target};

use crate::AppState;
use crate::vault::{text, with_vault};

/// Output is gathered into events of about this size.
const BATCH_LIMIT: usize = 64 * 1024;
/// The closest two events come while a batch is still filling. Output after a
/// quiet spell, such as the echo of a keystroke, is sent at once.
const BATCH_WINDOW: Duration = Duration::from_millis(8);
/// No more output is read while the webview has this much left to process.
/// Must exceed the step in which the UI acknowledges (`ui/src/lib/flow.js`),
/// or output that was consumed could hold the session paused.
const HIGH_WATER: u64 = 512 * 1024;
/// How long a paused session waits for progress before letting one batch
/// through, so that a lost acknowledgement cannot stop it for good.
const STALL_LIMIT: Duration = Duration::from_secs(5);

/// A session, and the output bytes the webview has processed.
type Open<S> = (S, watch::Sender<u64>);

/// The open sessions by id. Generic only so that tests need no connection.
pub(crate) struct Sessions<S = Session>(Arc<Mutex<HashMap<String, Open<S>>>>);

impl<S> Default for Sessions<S> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<S> Clone for Sessions<S> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<S: Clone> Sessions<S> {
    async fn insert(&self, id: String, session: S) -> watch::Receiver<u64> {
        let (acked, receiver) = watch::channel(0);
        self.0.lock().await.insert(id, (session, acked));
        receiver
    }

    async fn get(&self, id: &str) -> Option<S> {
        self.0.lock().await.get(id).map(|(session, _)| session.clone())
    }

    /// `consumed` counts from the start of the session, so a later
    /// acknowledgement makes up for one that was lost or arrived out of order.
    async fn acknowledge(&self, id: &str, consumed: u64) {
        if let Some((_, acked)) = self.0.lock().await.get(id) {
            acked.send_if_modified(|seen| {
                let newer = consumed > *seen;
                *seen = (*seen).max(consumed);
                newer
            });
        }
    }

    /// Also lifts the output limit, so that a closing session can drain.
    /// Returns with the lock released: closing can wait on a full input queue.
    async fn take(&self, id: &str) -> Option<S> {
        self.0.lock().await.remove(id).map(|(session, _)| session)
    }

    /// Forwards a session's events, then forgets the session.
    async fn serve(
        &self,
        id: &str,
        events: mpsc::Receiver<Event>,
        acked: watch::Receiver<u64>,
        send: impl FnMut(TermEvent) -> bool,
    ) {
        forward(events, acked, send).await;
        self.take(id).await;
    }
}

impl Sessions {
    pub async fn close_all(&self) {
        let sessions: Vec<_> = self.0.lock().await.drain().collect();
        for (_, (session, _)) in sessions {
            // Each on its own, so a stalled session cannot hold up locking.
            tauri::async_runtime::spawn(async move { session.close().await });
        }
    }
}

/// Passes events to the webview in order, joining output that arrives together.
/// Events are not taken while the webview is behind, which fills the session's
/// queue and so stops it reading from the server. Input is not affected.
/// Returns when the session has ended or `send` reports that nobody is listening.
async fn forward(
    mut events: mpsc::Receiver<Event>,
    mut acked: watch::Receiver<u64>,
    mut send: impl FnMut(TermEvent) -> bool,
) {
    let mut sent: Option<Instant> = None;
    let mut output = 0u64;
    loop {
        wait_for_webview(&mut acked, output).await;
        let Some(mut event) = events.recv().await else {
            return;
        };
        let mut following = None;
        if let Event::Output(batch) = &mut event {
            let deadline = sent.map(|at| at + BATCH_WINDOW);
            while batch.len() < BATCH_LIMIT {
                let next = match (events.try_recv(), deadline) {
                    (Ok(next), _) => next,
                    (Err(mpsc::error::TryRecvError::Empty), Some(deadline)) if deadline > Instant::now() => {
                        match timeout_at(deadline, events.recv()).await {
                            Ok(Some(next)) => next,
                            _ => break,
                        }
                    }
                    _ => break,
                };
                match next {
                    Event::Output(more) => batch.extend_from_slice(&more),
                    closed => {
                        following = Some(closed);
                        break;
                    }
                }
            }
            sent = Some(Instant::now());
            output += batch.len() as u64;
        }
        for event in std::iter::once(event).chain(following) {
            let last = matches!(event, Event::Closed { .. });
            if !send(term_event(event)) || last {
                return;
            }
        }
    }
}

/// Waits while `HIGH_WATER` or more of the `output` sent is unprocessed. Gives
/// up after `STALL_LIMIT` without progress, or once the session has been taken.
async fn wait_for_webview(acked: &mut watch::Receiver<u64>, output: u64) {
    while output.saturating_sub(*acked.borrow_and_update()) >= HIGH_WATER {
        if !matches!(timeout(STALL_LIMIT, acked.changed()).await, Ok(Ok(()))) {
            break;
        }
    }
}

fn term_event(event: Event) -> TermEvent {
    match event {
        Event::Output(bytes) => TermEvent::Output {
            data: BASE64.encode(&bytes),
        },
        Event::Closed { exit_code } => TermEvent::Closed { exit_code },
    }
}

#[derive(Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum TermEvent {
    Output { data: String },
    Closed { exit_code: Option<u32> },
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Connected {
    Ok { session_id: String },
    UnknownHost { fingerprint: String },
    HostChanged { expected: String, actual: String },
}

/// What to sign in to a host with.
pub(crate) fn credential(data: &Data, host: &Host, auth: &Auth) -> Result<Credential, Error> {
    Ok(match auth {
        Auth::Inherit | Auth::Auto => Credential::Auto {
            // Our key for servers shared with us. Offering it gives an
            // address nothing to reuse, so a changed one is not held back.
            own_key: data
                .is_received(&host.id)
                .then(|| data.identity.as_ref().and_then(|i| i.ssh_private()))
                .flatten()
                .map(|key| key.to_string().into()),
            identity_files: Vec::new(),
            use_agent: true,
        },
        Auth::Password { password } => Credential::Password(password.clone().into()),
        Auth::Key { key_id } => {
            let key = data
                .keys
                .iter()
                .find(|k| &k.id == key_id)
                .ok_or_else(|| Error::Invalid("key not found".into()))?;
            Credential::Key {
                private_key: key.private_key.clone().into(),
                passphrase: key.passphrase.clone().map(Into::into),
            }
        }
    })
}

/// Fills in what `~/.ssh/config` says about the address, where there is one.
pub(crate) async fn resolve(target: Target, port_set: bool) -> Result<Target, String> {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    return tauri::async_runtime::spawn_blocking(move || apply_ssh_config(target, port_set))
        .await
        .map_err(text)?;
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = port_set;
        Ok(target)
    }
}

/// `trust` is a fingerprint the user has just approved for an unseen host.
#[tauri::command]
pub(crate) async fn ssh_connect(
    state: State<'_, AppState>,
    host_id: String,
    cols: u32,
    rows: u32,
    trust: Option<String>,
    on_event: Channel<TermEvent>,
) -> Result<Connected, String> {
    let (mut target, newly_trusted, port_set, label) = with_vault(&state, |vault| {
        let data = vault.data();
        let host = data
            .hosts
            .iter()
            .find(|h| h.id == host_id)
            .ok_or_else(|| Error::Invalid("no such host".into()))?;
        let settings = data.effective(host);
        let credential = credential(data, host, &settings.auth)?;
        let port = settings.port.unwrap_or(22);
        let saved = data.fingerprint_for(&host.address, port).map(String::from);
        // An approval never overrides a fingerprint that is already saved.
        let newly_trusted = trust.filter(|_| saved.is_none());
        let target = Target {
            address: host.address.clone(),
            port,
            username: settings.username,
            credential,
            known_fingerprint: saved.or_else(|| newly_trusted.clone()),
            // Both are offered on the Mac only.
            mosh: cfg!(target_os = "macos") && settings.mosh,
            tmux: cfg!(target_os = "macos") && settings.tmux,
        };
        Ok((target, newly_trusted, settings.port.is_some(), host.label.clone()))
    })?;

    // The fingerprint is remembered under the name the user typed, not the resolved one.
    let (address, port) = (target.address.clone(), target.port);
    target = resolve(target, port_set).await?;
    if target.username.is_empty() {
        return Err("enter a username for this host".into());
    }
    let username = target.username.clone();
    let result = tosh_ssh::connect(target, cols, rows).await;

    // The host key has been verified by the time login succeeds or is refused.
    if let Some(fingerprint) = newly_trusted
        && matches!(result, Ok(_) | Err(tosh_ssh::Error::AuthFailed))
    {
        with_vault(&state, |vault| {
            vault.update(|data| {
                data.trust(&address, port, &fingerprint);
                Ok(())
            })
        })?;
    }

    let (session, events) = match result {
        Ok(connected) => connected,
        Err(tosh_ssh::Error::UnknownHost { fingerprint }) => return Ok(Connected::UnknownHost { fingerprint }),
        Err(tosh_ssh::Error::HostKeyChanged { expected, actual }) => {
            return Ok(Connected::HostChanged { expected, actual });
        }
        Err(error) => return Err(text(error)),
    };

    crate::sync::record(&state, label, address, username);
    let session_id = new_id();
    let sessions = state.sessions.clone();
    let acked = sessions.insert(session_id.clone(), session).await;
    let id = session_id.clone();
    tauri::async_runtime::spawn(async move {
        let send = |event| on_event.send(event).is_ok();
        sessions.serve(&id, events, acked, send).await;
    });
    Ok(Connected::Ok { session_id })
}

/// Treats the address as `ssh` would: it may be an alias from `~/.ssh/config`.
/// Values set in Tosh, on the host or its groups, win over the config.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn apply_ssh_config(mut target: Target, port_set: bool) -> Result<Target, String> {
    let user = Some(target.username.as_str()).filter(|u| !u.is_empty());
    let Some(config) = tosh_ssh::config::resolve(&target.address, user) else {
        return Ok(target);
    };
    if config.proxied {
        return Err("this host uses ProxyJump or ProxyCommand, which Tosh does not support yet".into());
    }
    if target.username.is_empty() {
        target.username = config.user;
    }
    if !port_set {
        target.port = config.port;
    }
    target.address = config.hostname;
    if let Credential::Auto {
        identity_files,
        use_agent,
        ..
    } = &mut target.credential
    {
        *identity_files = config.identity_files;
        *use_agent = !config.identities_only;
    }
    Ok(target)
}

#[tauri::command]
pub(crate) async fn ssh_write(state: State<'_, AppState>, session_id: String, data: String) -> Result<(), String> {
    if let Some(session) = state.sessions.get(&session_id).await {
        session.write(data.into_bytes()).await;
    }
    Ok(())
}

/// The webview has processed `consumed` bytes of the session's output so far.
#[tauri::command]
pub(crate) async fn ssh_ack(state: State<'_, AppState>, session_id: String, consumed: u64) -> Result<(), String> {
    state.sessions.acknowledge(&session_id, consumed).await;
    Ok(())
}

#[tauri::command]
pub(crate) async fn ssh_resize(
    state: State<'_, AppState>,
    session_id: String,
    cols: u32,
    rows: u32,
) -> Result<(), String> {
    if let Some(session) = state.sessions.get(&session_id).await {
        session.resize(cols, rows).await;
    }
    Ok(())
}

#[tauri::command]
pub(crate) async fn ssh_close(state: State<'_, AppState>, session_id: String) -> Result<(), String> {
    if let Some(session) = state.sessions.take(&session_id).await {
        session.close().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What reached the webview: the joined output, the event count and the exit code.
    #[derive(Default)]
    struct Received {
        output: Vec<u8>,
        events: usize,
        closed: Option<Option<u32>>,
    }

    impl Received {
        fn take(&mut self, event: TermEvent) {
            self.events += 1;
            assert!(self.closed.is_none(), "nothing may follow the close");
            match event {
                TermEvent::Output { data } => self.output.extend(BASE64.decode(data.as_bytes()).unwrap()),
                TermEvent::Closed { exit_code } => self.closed = Some(exit_code),
            }
        }
    }

    /// A receiver whose sender is gone, so nothing is ever held back.
    fn unlimited() -> watch::Receiver<u64> {
        watch::channel(0).1
    }

    /// Lets the forwarder run until it can do no more without time passing.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    /// A forwarder with 4 MiB of output queued, then a close, and what it sends.
    async fn flooded(
        sessions: &Sessions<()>,
    ) -> (tokio::task::JoinHandle<()>, mpsc::UnboundedReceiver<TermEvent>) {
        let acked = sessions.insert("id".into(), ()).await;
        let (tx, rx) = mpsc::channel(128);
        for _ in 0..64 {
            tx.try_send(Event::Output(vec![b'x'; BATCH_LIMIT])).unwrap();
        }
        tx.try_send(Event::Closed { exit_code: Some(0) }).unwrap();
        let (seen_tx, seen) = mpsc::unbounded_channel();
        let sessions = sessions.clone();
        let task = tokio::spawn(async move {
            sessions.serve("id", rx, acked, move |e| seen_tx.send(e).is_ok()).await;
        });
        (task, seen)
    }

    fn drain(seen: &mut mpsc::UnboundedReceiver<TermEvent>, got: &mut Received) {
        while let Ok(event) = seen.try_recv() {
            got.take(event);
        }
    }

    const HIGH: usize = HIGH_WATER as usize;

    #[tokio::test(start_paused = true)]
    async fn output_pauses_until_the_webview_catches_up() {
        let sessions = Sessions::<()>::default();
        let (task, mut seen) = flooded(&sessions).await;
        let mut got = Received::default();
        settle().await;
        drain(&mut seen, &mut got);
        assert_eq!(got.output.len(), HIGH);
        // Too little progress to get below the mark.
        sessions.acknowledge("id", 0).await;
        settle().await;
        drain(&mut seen, &mut got);
        assert_eq!(got.output.len(), HIGH);
        sessions.acknowledge("id", BATCH_LIMIT as u64).await;
        // An older acknowledgement arriving late changes nothing.
        sessions.acknowledge("id", 1).await;
        settle().await;
        drain(&mut seen, &mut got);
        assert_eq!(got.output.len(), HIGH + BATCH_LIMIT);
        while got.closed.is_none() {
            sessions.acknowledge("id", got.output.len() as u64).await;
            settle().await;
            drain(&mut seen, &mut got);
        }
        assert_eq!(got.output.len(), 64 * BATCH_LIMIT);
        task.await.unwrap();
        assert!(sessions.get("id").await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn lost_acknowledgements_only_slow_the_session() {
        let sessions = Sessions::<()>::default();
        let (task, mut seen) = flooded(&sessions).await;
        let mut got = Received::default();
        settle().await;
        drain(&mut seen, &mut got);
        tokio::time::sleep(STALL_LIMIT).await;
        drain(&mut seen, &mut got);
        assert_eq!(got.output.len(), HIGH + BATCH_LIMIT);
        task.await.unwrap();
        drain(&mut seen, &mut got);
        assert_eq!((got.output.len(), got.closed), (64 * BATCH_LIMIT, Some(Some(0))));
    }

    #[tokio::test(start_paused = true)]
    async fn closing_a_paused_session_drains_it_at_once() {
        let sessions = Sessions::<()>::default();
        let (task, mut seen) = flooded(&sessions).await;
        settle().await;
        let started = Instant::now();
        sessions.take("id").await;
        task.await.unwrap();
        assert!(started.elapsed() < STALL_LIMIT);
        let mut got = Received::default();
        drain(&mut seen, &mut got);
        assert_eq!((got.output.len(), got.closed), (64 * BATCH_LIMIT, Some(Some(0))));
    }

    #[tokio::test]
    async fn queued_output_is_batched_in_order_and_flushed_on_close() {
        let (tx, rx) = mpsc::channel(256);
        let mut expected = Vec::new();
        for i in 0..100u8 {
            let chunk = vec![i; 4096];
            expected.extend_from_slice(&chunk);
            tx.try_send(Event::Output(chunk)).unwrap();
        }
        tx.try_send(Event::Closed { exit_code: Some(3) }).unwrap();
        let mut got = Received::default();
        forward(rx, unlimited(), |event| {
            got.take(event);
            true
        })
        .await;
        assert_eq!(got.output, expected);
        assert_eq!(got.closed, Some(Some(3)));
        // 400 KiB in batches of 64 KiB, then the close.
        assert_eq!(got.events, 8);
    }

    #[tokio::test]
    async fn output_is_flushed_when_the_session_goes_away_without_closing() {
        let (tx, rx) = mpsc::channel(8);
        tx.try_send(Event::Output(b"a".to_vec())).unwrap();
        tx.try_send(Event::Output(b"b".to_vec())).unwrap();
        drop(tx);
        let mut got = Received::default();
        forward(rx, unlimited(), |event| {
            got.take(event);
            true
        })
        .await;
        assert_eq!((got.output.as_slice(), got.events), (&b"ab"[..], 1));
    }

    #[tokio::test]
    async fn a_finished_session_is_forgotten() {
        let sessions = Sessions::<()>::default();
        for (id, listening) in [("ended", true), ("abandoned", false)] {
            let acked = sessions.insert(id.into(), ()).await;
            let (tx, rx) = mpsc::channel(8);
            tx.try_send(Event::Closed { exit_code: None }).unwrap();
            drop(tx);
            sessions.serve(id, rx, acked, |_| listening).await;
            assert!(sessions.get(id).await.is_none());
        }
    }

    /// The forwarder as it was before batching, for comparison.
    async fn unbatched(mut events: mpsc::Receiver<Event>, mut send: impl FnMut(TermEvent) -> bool) {
        while let Some(event) = events.recv().await {
            if !send(term_event(event)) {
                break;
            }
        }
    }

    /// Returns events sent and seconds taken. A zero `gap` floods the queue.
    async fn throughput(batched: bool, chunk: usize, total: usize, gap: Duration) -> (usize, f64) {
        let (tx, rx) = mpsc::channel(256);
        let started = std::time::Instant::now();
        let producer = std::thread::spawn(move || {
            for i in 0..total / chunk {
                while started.elapsed() < gap * i as u32 {
                    std::hint::spin_loop();
                }
                tx.blocking_send(Event::Output(vec![b'x'; chunk])).unwrap();
            }
        });
        let mut events = 0;
        let send = |event| {
            std::hint::black_box(&event);
            events += 1;
            true
        };
        if batched {
            forward(rx, unlimited(), send).await;
        } else {
            unbatched(rx, send).await;
        }
        producer.join().unwrap();
        (events, started.elapsed().as_secs_f64())
    }

    /// Delay from a lone chunk entering the queue to its event, in milliseconds.
    async fn echo(batched: bool, pause: Duration) -> (f64, f64) {
        let (tx, rx) = mpsc::channel(8);
        let (seen_tx, mut seen) = mpsc::unbounded_channel();
        let send = move |_| seen_tx.send(std::time::Instant::now()).is_ok();
        let task = if batched {
            tokio::spawn(forward(rx, unlimited(), send))
        } else {
            tokio::spawn(unbatched(rx, send))
        };
        let mut delays = Vec::new();
        for _ in 0..200 {
            tokio::time::sleep(pause).await;
            let at = std::time::Instant::now();
            tx.send(Event::Output(b"a".to_vec())).await.unwrap();
            delays.push((seen.recv().await.unwrap() - at).as_secs_f64() * 1000.0);
        }
        drop(tx);
        task.await.unwrap();
        delays.sort_by(f64::total_cmp);
        (delays[100], delays[198])
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "benchmark: cargo test --release -p tosh-app benchmark -- --ignored --nocapture"]
    async fn forwarder_benchmark() {
        const MIB: usize = 1024 * 1024;
        for (name, chunk, total, gap) in [
            ("flood, 4 KiB chunks", 4096, 256 * MIB, 0),
            ("flood, 256 B chunks", 256, 32 * MIB, 0),
            ("paced, 4 KiB every 100 us", 4096, 64 * MIB, 100),
        ] {
            for (label, batched) in [("before", false), ("after", true)] {
                let (events, seconds) = throughput(batched, chunk, total, Duration::from_micros(gap)).await;
                println!(
                    "{name:26} {label:6} {events:7} events {:9.0} events/s {:7.0} MiB/s",
                    events as f64 / seconds,
                    total as f64 / MIB as f64 / seconds,
                );
            }
        }
        for (name, pause) in [("idle 30 ms", 30), ("back to back", 0)] {
            for (label, batched) in [("before", false), ("after", true)] {
                let (median, p99) = echo(batched, Duration::from_millis(pause)).await;
                println!("echo, {name:20} {label:6} median {median:.3} ms, p99 {p99:.3} ms");
            }
        }
    }
}
