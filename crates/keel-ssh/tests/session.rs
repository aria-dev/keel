use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use keel_ssh::{Credential, Error, Event, Target, authorized_keys, connect, generate_key, login, public_key_of};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId};
use tokio::net::TcpListener;
use tokio::sync::Notify;

/// A server that accepts one password and echoes whatever it receives.
struct Echo;

impl server::Handler for Echo {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == "right" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())?;
        Ok(())
    }
}

const FLOOD: usize = 32 * 1024 * 1024;

/// A server whose shell writes `FLOOD` bytes as fast as the client allows.
#[derive(Clone, Default)]
struct Flood {
    channel: Arc<std::sync::Mutex<Option<Channel<Msg>>>>,
    sent: Arc<AtomicUsize>,
    interrupted: Arc<Notify>,
}

impl server::Handler for Flood {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        *self.channel.lock().unwrap() = Some(channel);
        reply.accept().await;
        Ok(())
    }

    async fn shell_request(&mut self, _: ChannelId, _: &mut Session) -> Result<(), Self::Error> {
        let channel = self.channel.lock().unwrap().take().unwrap();
        let sent = self.sent.clone();
        tokio::spawn(async move {
            let chunk = vec![b'y'; 32 * 1024];
            for _ in 0..FLOOD / chunk.len() {
                channel.data_bytes(chunk.clone()).await.unwrap();
                sent.fetch_add(chunk.len(), Ordering::SeqCst);
            }
            let _ = channel.close().await;
        });
        Ok(())
    }

    async fn data(&mut self, _: ChannelId, data: &[u8], _: &mut Session) -> Result<(), Self::Error> {
        if data == b"\x03" {
            self.interrupted.notify_one();
        }
        Ok(())
    }
}

async fn serve() -> u16 {
    serve_with(|| Echo).await
}

async fn serve_with<H>(handler: impl Fn() -> H + Send + 'static) -> u16
where
    H: server::Handler<Error = russh::Error> + Send + 'static,
{
    let host_key = russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let mut config = server::Config::default();
    config.keys.push(host_key);
    config.auth_rejection_time = std::time::Duration::from_millis(10);
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let config = config.clone();
            let handler = handler();
            tokio::spawn(async move {
                if let Ok(running) = server::run_stream(config, stream, handler).await {
                    let _ = running.await;
                }
            });
        }
    });
    port
}

fn target(port: u16, password: &str, fingerprint: Option<String>) -> Target {
    Target {
        address: "127.0.0.1".into(),
        port,
        username: "me".into(),
        credential: Credential::Password(password.to_string().into()),
        known_fingerprint: fingerprint,
        tmux: false,
        mosh: false,
    }
}

#[tokio::test]
async fn host_keys_are_verified_and_the_shell_streams_data() {
    let port = serve().await;

    let fingerprint = match connect(target(port, "right", None), 80, 24).await {
        Err(Error::UnknownHost { fingerprint }) => fingerprint,
        _ => panic!("an unseen host must not be trusted silently"),
    };
    assert!(matches!(
        connect(target(port, "right", Some("SHA256:other".into())), 80, 24).await,
        Err(Error::HostKeyChanged { .. })
    ));
    assert!(matches!(
        connect(target(port, "wrong", Some(fingerprint.clone())), 80, 24).await,
        Err(Error::AuthFailed)
    ));

    let (session, mut events) = connect(target(port, "right", Some(fingerprint)), 80, 24).await.unwrap();
    assert!(session.write(b"hello".to_vec()).await);
    match events.recv().await {
        Some(Event::Output(data)) => assert_eq!(data, b"hello"),
        other => panic!("unexpected event: {other:?}"),
    }
    session.close().await;
}

/// What the app relies on to hold back a fast server: events left in the queue
/// stop the server sending, while input still reaches it.
#[tokio::test]
async fn unread_output_stops_the_server_but_not_the_keyboard() {
    let flood = Flood::default();
    let server = flood.clone();
    let port = serve_with(move || server.clone()).await;
    let mut to = target(port, "", None);
    to.credential = Credential::Auto {
        own_key: None,
        identity_files: Vec::new(),
        use_agent: false,
    };
    let Err(Error::UnknownHost { fingerprint }) = connect(to, 80, 24).await else {
        panic!("expected an unseen host");
    };
    let mut to = target(port, "", Some(fingerprint));
    to.credential = Credential::Auto {
        own_key: None,
        identity_files: Vec::new(),
        use_agent: false,
    };
    let (session, mut events) = connect(to, 80, 24).await.unwrap();

    tokio::time::sleep(Duration::from_secs(1)).await;
    let stalled_at = flood.sent.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(flood.sent.load(Ordering::SeqCst), stalled_at);
    // The receive window, and what had left it for the event queue.
    assert!(stalled_at < FLOOD / 4, "{stalled_at} bytes were accepted unread");

    assert!(session.write(b"\x03".to_vec()).await);
    tokio::time::timeout(Duration::from_secs(5), flood.interrupted.notified())
        .await
        .expect("Ctrl+C must arrive while output is held back");

    let mut received = 0;
    while let Some(event) = events.recv().await {
        match event {
            Event::Output(data) => received += data.len(),
            Event::Closed { .. } => break,
        }
    }
    assert_eq!(received, FLOOD);
}

#[test]
fn generated_keys_can_be_read_back() {
    let pair = generate_key("test").unwrap();
    assert_eq!(public_key_of(&pair.private_key, None).unwrap(), pair.public_key);
    assert!(public_key_of("not a key", None).is_err());
}

/// A server with one public key in its `authorized_keys`.
struct Keyed(String);

impl server::Handler for Keyed {
    type Error = russh::Error;

    async fn auth_publickey(&mut self, _: &str, offered: server::VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        Ok(
            if offered.public_key.to_openssh().is_ok_and(|k| k.starts_with(&self.0)) {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
}

/// How a member gets into a server shared with them.
#[tokio::test]
async fn a_key_from_the_vault_signs_in_without_any_file_or_agent() {
    let (ours, other) = (generate_key("keel").unwrap(), generate_key("keel").unwrap());
    let installed = ours.public_key.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    let port = serve_with(move || Keyed(installed.clone())).await;
    let with = |key: &str, fingerprint: Option<String>| {
        let mut to = target(port, "", fingerprint);
        to.credential = Credential::Auto {
            own_key: Some(key.to_string().into()),
            identity_files: Vec::new(),
            use_agent: false,
        };
        to
    };
    let Err(Error::UnknownHost { fingerprint }) = connect(with(&ours.private_key, None), 80, 24).await else {
        panic!("expected an unseen host");
    };
    assert!(matches!(
        connect(with(&other.private_key, Some(fingerprint.clone())), 80, 24).await,
        Err(Error::AuthFailed)
    ));
    let (session, _events) = connect(with(&ours.private_key, Some(fingerprint)), 80, 24)
        .await
        .unwrap();
    session.close().await;
}

/// A server that runs commands with `sh` in its own home, and lets in the
/// owner's password or any key in that home's `authorized_keys`.
#[derive(Clone)]
struct Machine(std::path::PathBuf);

impl server::Handler for Machine {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if password == "owner-pass" {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(&mut self, _: &str, offered: server::VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        let installed = std::fs::read_to_string(self.0.join(".ssh/authorized_keys")).unwrap_or_default();
        let offered = offered.public_key.to_openssh().unwrap_or_default();
        Ok(if installed.lines().any(|l| l.starts_with(&offered)) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let status = std::process::Command::new("sh")
            .args(["-c", &String::from_utf8_lossy(data)])
            .env("HOME", self.0.to_string_lossy().replace('\\', "/"))
            .status()?;
        session.channel_success(channel)?;
        session.exit_status_request(channel, status.code().unwrap_or(1) as u32)?;
        session.close(channel)?;
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        session.data(channel, b"signed in to the test server\r\n$ ".to_vec())?;
        Ok(())
    }
}

/// The whole of granting and revoking, as the app does it.
#[tokio::test]
async fn a_granted_key_signs_in_until_it_is_removed() {
    if std::process::Command::new("sh")
        .arg("-c")
        .arg("exit 0")
        .status()
        .is_err()
    {
        return;
    }
    let home = std::env::temp_dir().join(format!("keel-machine-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let machine = Machine(home.clone());
    let port = serve_with(move || machine.clone()).await;
    let member = generate_key("keel").unwrap();
    let public = member
        .public_key
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");

    let Err(Error::UnknownHost { fingerprint }) = connect(target(port, "owner-pass", None), 80, 24).await else {
        panic!("expected an unseen host");
    };
    let as_owner = || target(port, "owner-pass", Some(fingerprint.clone()));
    let as_member = || {
        let mut to = target(port, "", Some(fingerprint.clone()));
        to.credential = Credential::Auto {
            own_key: Some(member.private_key.clone().into()),
            identity_files: Vec::new(),
            use_agent: false,
        };
        to
    };
    let run = async |command: Option<String>| login(as_owner()).await.unwrap().run(&command.unwrap()).await.unwrap();

    assert!(matches!(connect(as_member(), 80, 24).await, Err(Error::AuthFailed)));
    assert_eq!(run(authorized_keys::add(&public, "ben@example.com")).await, 0);
    let (session, _events) = connect(as_member(), 80, 24).await.unwrap();
    session.close().await;
    assert_eq!(run(authorized_keys::remove(&public, "ben@example.com")).await, 0);
    assert!(matches!(connect(as_member(), 80, 24).await, Err(Error::AuthFailed)));
    std::fs::remove_dir_all(&home).unwrap();
}
