//! What keeps requests from using up the server, and what every answer carries.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use tokio::sync::{Semaphore, oneshot};
use tokio::time::timeout;

/// Answers up to this size are too small to need counting while they are sent.
const SMALL_ANSWER: usize = 64 * 1024;
/// The longest a slow reader keeps others waiting.
const SEND_TIME: Duration = Duration::from_secs(60);

/// Turns at handling a vault or document.
pub(crate) struct Turns {
    all: Arc<Semaphore>,
    /// How many of `all` one account may hold, so that its slow requests cannot
    /// take every turn.
    per_account: usize,
    /// By account. Only signed-in callers get here, so this stays small.
    accounts: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl Turns {
    pub(crate) fn new(at_once: usize, per_account: usize) -> Arc<Self> {
        Arc::new(Self {
            all: Arc::new(Semaphore::new(at_once)),
            per_account,
            accounts: Mutex::default(),
        })
    }

    fn of(&self, account: &str) -> Arc<Semaphore> {
        // Nothing panics while holding the lock.
        let mut accounts = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
        let turns = accounts.entry(account.into());
        turns.or_insert_with(|| Arc::new(Semaphore::new(self.per_account))).clone()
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

/// Lets only as many requests through at once as `turns` allows. A large answer
/// keeps its place until it has been sent.
pub(crate) async fn one_of_few(
    State(turns): State<Arc<Turns>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let closed = |_| StatusCode::SERVICE_UNAVAILABLE;
    let account = request.extensions().get::<Account>().map(|a| turns.of(&a.0));
    // The account's turn first, so that waiting for it holds up nobody else.
    let own = match account {
        Some(own) => Some(own.acquire_owned().await.map_err(closed)?),
        None => None,
    };
    let permit = (own, turns.all.clone().acquire_owned().await.map_err(closed)?);
    let (parts, body) = next.run(request).await.into_parts();
    // Already in memory: every answer here is built whole.
    let bytes = to_bytes(body, usize::MAX)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Response::from_parts(parts, Body::from(hold(bytes, permit, SEND_TIME))))
}

/// Holds `permit` until the returned bytes are dropped, or `limit` passes.
fn hold(bytes: Bytes, permit: impl Send + 'static, limit: Duration) -> Bytes {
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
    let (sent, dropped) = oneshot::channel();
    tokio::spawn(async move {
        let _permit = permit;
        // Ends with an error, as nothing is sent, once the sender is dropped.
        let _ = timeout(limit, dropped).await;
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::middleware::from_fn_with_state;
    use axum::routing::{MethodRouter, get};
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

    #[tokio::test]
    async fn a_large_answer_keeps_its_place_until_sent_but_not_for_ever() {
        let permits = Arc::new(Semaphore::new(1));
        let take = || permits.clone().try_acquire_owned().unwrap();
        let free = |within| timeout(within, permits.acquire());
        let large = || Bytes::from(vec![0; SMALL_ANSWER + 1]);
        let short = Duration::from_millis(50);

        let held = hold(large(), take(), SEND_TIME);
        assert!(free(short).await.is_err());
        drop(held);
        assert!(free(SEND_TIME).await.is_ok());

        let _unsent = hold(large(), take(), short);
        assert!(free(SEND_TIME).await.is_ok());

        let _small = hold(Bytes::from_static(b"ok"), take(), SEND_TIME);
        assert!(free(short).await.is_ok());
    }
}
