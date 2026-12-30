//! What keeps requests from using up the server, and what every answer carries.

use std::collections::HashMap;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::timeout;

use crate::BODY_LIMIT;
use crate::serve::Cut;

/// Answers up to this size are too small to need counting while they are sent.
const SMALL_ANSWER: usize = 64 * 1024;
/// The longest a slow reader keeps others waiting.
const SEND_TIME: Duration = Duration::from_secs(60);
/// Silence this long in the middle of an upload ends it.
const BODY_IDLE: Duration = Duration::from_secs(10);
/// This much of each upload is read without counting against `READ_AHEAD`, so
/// that small ones are never turned away.
const FREE_BODY: usize = 128 * 1024;
/// The most held beyond that by uploads still arriving or waiting for a turn.
const READ_AHEAD: usize = 16 * 1024 * 1024;
/// Of that, the most for one account: room for one upload of any size.
const READ_AHEAD_PER_ACCOUNT: usize = BODY_LIMIT;

/// Turns at handling a vault or document.
pub(crate) struct Turns {
    all: Arc<Semaphore>,
    /// How many of `all` one account may hold, so that its slow requests cannot
    /// take every turn.
    per_account: usize,
    /// By account. Only signed-in callers get here, so this stays small.
    accounts: Mutex<HashMap<String, Own>>,
    /// Bytes of `READ_AHEAD` not in use.
    ahead: Arc<Semaphore>,
    idle: Duration,
    send_time: Duration,
}

/// What one account may use.
#[derive(Clone)]
struct Own {
    turns: Arc<Semaphore>,
    ahead: Arc<Semaphore>,
}

impl Turns {
    pub(crate) fn new(at_once: usize, per_account: usize) -> Arc<Self> {
        Arc::new(Self {
            all: Arc::new(Semaphore::new(at_once)),
            per_account,
            accounts: Mutex::default(),
            ahead: Arc::new(Semaphore::new(READ_AHEAD)),
            idle: BODY_IDLE,
            send_time: SEND_TIME,
        })
    }

    fn of(&self, account: &str) -> Own {
        // Nothing panics while holding the lock.
        let mut accounts = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
        let own = accounts.entry(account.into()).or_insert_with(|| Own {
            turns: Arc::new(Semaphore::new(self.per_account)),
            ahead: Arc::new(Semaphore::new(READ_AHEAD_PER_ACCOUNT)),
        });
        own.clone()
    }
}

/// Whom a request's turn counts against, set once the caller is known.
#[derive(Clone)]
pub(crate) struct Account(pub String);

pub(crate) async fn time_limit(
    State(limit): State<Duration>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    timeout(limit, next.run(request))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)
}

/// Lets only as many requests through at once as `turns` allows. An upload is
/// read before it takes one of the shared turns, so a slow sender holds up only
/// its own account. A large answer keeps its place until it has been sent; one
/// still unsent after `send_time` loses its connection, so that its memory is
/// free before its place is.
pub(crate) async fn one_of_few(
    State(turns): State<Arc<Turns>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let closed = |_| StatusCode::SERVICE_UNAVAILABLE;
    let account = request.extensions().get::<Account>().map(|a| turns.of(&a.0));
    // The account's turn first, so that waiting for it holds up nobody else.
    let own = match &account {
        Some(own) => Some(own.turns.clone().acquire_owned().await.map_err(closed)?),
        None => None,
    };
    let (parts, body) = request.into_parts();
    let cut = parts.extensions.get::<Cut>().cloned();
    let (body, ahead) = read_body(&turns, account.map(|a| a.ahead), body).await?;
    let permit = (own, turns.all.clone().acquire_owned().await.map_err(closed)?);
    // From here the turn accounts for the upload.
    drop(ahead);
    let request = Request::from_parts(parts, Body::from(body));
    let (parts, body) = next.run(request).await.into_parts();
    // Already in memory: every answer here is built whole.
    let bytes = to_bytes(body, usize::MAX)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Response::from_parts(
        parts,
        Body::from(hold(bytes, permit, turns.send_time, cut)),
    ))
}

/// The whole upload, with its share of `READ_AHEAD`. Fails if the sender goes
/// quiet, or if there is no room for more: waiting for room while holding some
/// could leave every upload stuck.
async fn read_body(
    turns: &Turns,
    own: Option<Arc<Semaphore>>,
    mut body: Body,
) -> Result<(Bytes, Vec<OwnedSemaphorePermit>), StatusCode> {
    // Sized once when the length is known, rather than grown.
    let expected = body.size_hint().exact().unwrap_or(0);
    let mut read = Vec::with_capacity(expected.min(BODY_LIMIT as u64) as usize);
    // The account's room first: being over that takes nothing from others.
    let mut rooms: Vec<_> = own.into_iter().chain([turns.ahead.clone()]).collect();
    let mut ahead: Vec<OwnedSemaphorePermit> = Vec::new();
    let mut counted = 0;
    loop {
        let frame = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
        let Some(frame) = timeout(turns.idle, frame)
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
        else {
            return Ok((read.into(), ahead));
        };
        let Ok(data) = frame.map_err(|_| StatusCode::BAD_REQUEST)?.into_data() else {
            continue;
        };
        let length = read.len() + data.len();
        if length > BODY_LIMIT {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let due = length.saturating_sub(FREE_BODY);
        if due > counted {
            for room in &mut rooms {
                let more = room.clone().try_acquire_many_owned((due - counted) as u32);
                ahead.push(more.map_err(|_| StatusCode::TOO_MANY_REQUESTS)?);
            }
            counted = due;
        }
        read.extend_from_slice(&data);
    }
}

/// Holds `permit` for as long as the returned bytes exist. If that is longer
/// than `limit`, `cut` drops the connection holding them. With nothing to cut,
/// as under another server than `serve`, the permit is given up at `limit`.
fn hold(bytes: Bytes, permit: impl Send + 'static, limit: Duration, cut: Option<Cut>) -> Bytes {
    struct Held {
        bytes: Bytes,
        _sent: oneshot::Sender<()>,
    }
    impl AsRef<[u8]> for Held {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }
    if bytes.len() <= SMALL_ANSWER {
        return bytes;
    }
    let (sent, mut dropped) = oneshot::channel();
    tokio::spawn(async move {
        let _permit = permit;
        // Ends with an error, as nothing is sent, once the sender is dropped.
        if timeout(limit, &mut dropped).await.is_err()
            && let Some(cut) = cut
        {
            cut.0.notify_one();
            let _ = dropped.await;
        }
    });
    Bytes::from_owner(Held { bytes, _sent: sent })
}

/// Answers are for the caller alone, and are what they say they are.
pub(crate) async fn private_answers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    response
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::extract::DefaultBodyLimit;
    use axum::middleware::from_fn_with_state;
    use axum::routing::{MethodRouter, get, put};
    use axum::{Extension, Router};

    use super::*;

    async fn serve(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        url
    }

    fn status(url: String) -> tokio::task::JoinHandle<u16> {
        tokio::task::spawn_blocking(move || match ureq::get(&url).call() {
            Ok(response) => response.status().as_u16(),
            Err(ureq::Error::StatusCode(status)) => status,
            Err(error) => panic!("{error}"),
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_request_that_takes_too_long_is_given_up() {
        let app = Router::new()
            .route("/", get(std::future::pending::<()>))
            .layer(from_fn_with_state(Duration::from_millis(50), time_limit));
        assert_eq!(status(serve(app).await).await.unwrap(), 408);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn requests_wait_their_turn() {
        static INSIDE: AtomicUsize = AtomicUsize::new(0);
        static MOST: AtomicUsize = AtomicUsize::new(0);
        let slow = || async {
            MOST.fetch_max(INSIDE.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(100)).await;
            INSIDE.fetch_sub(1, Ordering::SeqCst);
        };
        let app = Router::new()
            .route("/", get(slow))
            .route_layer(from_fn_with_state(Turns::new(2, 2), one_of_few));
        let url = serve(app).await;
        let calls: Vec<_> = (0..6).map(|_| status(url.clone())).collect();
        for call in calls {
            assert_eq!(call.await.unwrap(), 200);
        }
        assert_eq!(MOST.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_account_cannot_take_every_turn() {
        // Long enough to stay in the way, short enough for the test to end.
        let slow = || async { tokio::time::sleep(Duration::from_secs(2)).await };
        let account = |name: &str| Extension(Account(name.into()));
        let turns = Turns::new(3, 2);
        let limited = |route: MethodRouter, name| {
            route
                .route_layer(from_fn_with_state(turns.clone(), one_of_few))
                .route_layer(account(name))
        };
        let app = Router::new()
            .route("/greedy", limited(get(slow), "greedy"))
            .route("/other", limited(get(|| async {}), "other"));
        let url = serve(app).await;
        let stuck: Vec<_> = (0..4).map(|_| status(format!("{url}/greedy"))).collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(turns.all.available_permits(), 1);
        let other = status(format!("{url}/other"));
        assert_eq!(timeout(Duration::from_secs(5), other).await.unwrap().unwrap(), 200);
        for call in stuck {
            assert_eq!(call.await.unwrap(), 200);
        }
    }

    /// An upload which sends `sent` of the `length` bytes it promises.
    fn upload(url: &str, path: &str, length: usize, sent: usize) -> TcpStream {
        let mut stream = TcpStream::connect(url.strip_prefix("http://").unwrap()).unwrap();
        let head = format!("PUT {path} HTTP/1.1\r\nhost: x\r\ncontent-length: {length}\r\n\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&vec![b'x'; sent]).unwrap();
        stream
    }

    /// The status line of the answer.
    fn answer(mut stream: TcpStream) -> tokio::task::JoinHandle<String> {
        tokio::task::spawn_blocking(move || {
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut start = [0; 12];
            stream.read_exact(&mut start).unwrap();
            String::from_utf8_lossy(&start).into_owned()
        })
    }

    fn uploads(turns: Arc<Turns>) -> Router {
        let length = |body: Bytes| async move { body.len().to_string() };
        Router::new()
            .route("/", put(length))
            .route_layer(from_fn_with_state(turns, one_of_few))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stalled_uploads_do_not_hold_up_another_account() {
        let turns = Turns::new(4, 2);
        let limited = |name: &str| {
            put(|_: Bytes| async {})
                .get(|| async {})
                .route_layer(from_fn_with_state(turns.clone(), one_of_few))
                .route_layer(Extension(Account(name.into())))
        };
        let app = Router::new()
            .route("/a", limited("a"))
            .route("/b", limited("b"))
            .route("/c", limited("c"));
        let url = serve(app).await;
        let _stalled: Vec<_> = ["/a", "/a", "/b", "/b"]
            .map(|path| upload(&url, path, 1_000_000, 200_000))
            .into();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let other = status(format!("{url}/c"));
        assert_eq!(timeout(Duration::from_secs(5), other).await.unwrap().unwrap(), 200);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_quiet_upload_is_dropped_but_a_slow_one_gets_through() {
        let mut turns = Turns::new(1, 1);
        Arc::get_mut(&mut turns).unwrap().idle = Duration::from_millis(500);
        let url = serve(uploads(turns)).await;

        let quiet = upload(&url, "/", 10, 1);
        assert_eq!(answer(quiet).await.unwrap(), "HTTP/1.1 408");

        // Longer in all than the silence allowed, but never silent that long.
        let mut slow = upload(&url, "/", 8, 0);
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            slow.write_all(b"x").unwrap();
        }
        assert_eq!(answer(slow).await.unwrap(), "HTTP/1.1 200");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn large_uploads_are_refused_when_there_is_no_room_to_read_them() {
        let turns = Turns::new(2, 2);
        let url = serve(uploads(turns.clone())).await;
        let taken = turns.ahead.clone().try_acquire_many_owned(READ_AHEAD as u32 - 1000);
        let large = upload(&url, "/", FREE_BODY + 2000, FREE_BODY + 2000);
        assert_eq!(answer(large).await.unwrap(), "HTTP/1.1 429");
        let small = upload(&url, "/", FREE_BODY, FREE_BODY);
        assert_eq!(answer(small).await.unwrap(), "HTTP/1.1 200");
        drop(taken);
        let large = upload(&url, "/", FREE_BODY + 2000, FREE_BODY + 2000);
        assert_eq!(answer(large).await.unwrap(), "HTTP/1.1 200");
        assert_eq!(turns.ahead.available_permits(), READ_AHEAD);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_account_cannot_fill_the_upload_room() {
        let turns = Turns::new(4, 2);
        let limited = |name: &str| {
            put(|_: Bytes| async {})
                .route_layer(DefaultBodyLimit::max(BODY_LIMIT))
                .route_layer(from_fn_with_state(turns.clone(), one_of_few))
                .route_layer(Extension(Account(name.into())))
        };
        let app = Router::new().route("/a", limited("a")).route("/b", limited("b"));
        let url = serve(app).await;
        // All but the last byte of a full upload, then a second one like it.
        let _first = upload(&url, "/a", BODY_LIMIT, BODY_LIMIT - 1);
        tokio::time::sleep(Duration::from_millis(500)).await;
        // It takes the room left to the account, and no more.
        let second = upload(&url, "/a", FREE_BODY * 3, FREE_BODY * 3);
        assert_eq!(answer(second).await.unwrap(), "HTTP/1.1 429");
        let other = upload(&url, "/b", 4 << 20, 4 << 20);
        assert_eq!(answer(other).await.unwrap(), "HTTP/1.1 200");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_reader_too_slow_loses_its_connection_and_its_buffer() {
        // More than the sockets on either side will take in.
        const LENGTH: usize = 32 << 20;
        let mut turns = Turns::new(1, 1);
        Arc::get_mut(&mut turns).unwrap().send_time = Duration::from_millis(500);
        let app = Router::new()
            .route("/", get(|| async { vec![0; LENGTH] }))
            .route_layer(from_fn_with_state(turns.clone(), one_of_few));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(crate::serve(listener, app, std::future::pending()));

        let mut stream = TcpStream::connect(url.strip_prefix("http://").unwrap()).unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(turns.all.available_permits(), 0);
        let freed = timeout(Duration::from_secs(5), turns.all.acquire()).await;
        drop(freed.expect("the turn was kept").unwrap());
        // Counted up to the end, a reset, or nothing more arriving.
        let received = tokio::task::spawn_blocking(move || {
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let (mut total, mut some) = (0, vec![0; 64 * 1024]);
            while total < LENGTH {
                match stream.read(&mut some) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => total += read,
                }
            }
            total
        });
        let received = received.await.unwrap();
        assert!(received < LENGTH, "the whole answer was still there");
    }

    #[tokio::test]
    async fn a_large_answer_keeps_its_place_until_sent_but_not_for_ever() {
        let permits = Arc::new(Semaphore::new(1));
        let take = || permits.clone().try_acquire_owned().unwrap();
        let free = |within| timeout(within, permits.acquire());
        let large = || Bytes::from(vec![0; SMALL_ANSWER + 1]);
        let short = Duration::from_millis(50);

        let held = hold(large(), take(), SEND_TIME, None);
        assert!(free(short).await.is_err());
        drop(held);
        assert!(free(SEND_TIME).await.is_ok());

        let _unsent = hold(large(), take(), short, None);
        assert!(free(SEND_TIME).await.is_ok());

        let _small = hold(Bytes::from_static(b"ok"), take(), SEND_TIME, None);
        assert!(free(short).await.is_ok());
    }
}
