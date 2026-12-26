//! Accepting connections. `axum::serve` cannot time out a client which is slow
//! to send its headers, nor let go of one which is slow to read.

use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::serve::Listener;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::{Service, service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};

/// The longest a connection may take to send a request's headers, or sit idle
/// between requests. Longer than the 90 s for which common reverse proxies keep
/// an idle connection, so that they close it first.
const HEADER_TIMEOUT: Duration = Duration::from_secs(100);

/// Carried by every request. Notifying it drops the connection, and with it
/// whatever is still waiting to be sent.
#[derive(Clone, Default)]
pub(crate) struct Cut(pub Arc<Notify>);

/// Serves `router` until `stop` resolves, then lets requests in progress finish.
pub async fn serve(listener: TcpListener, router: Router, stop: impl Future<Output = ()>) {
    serve_within(HEADER_TIMEOUT, listener, router, stop).await;
}

pub(crate) async fn serve_within(
    header_timeout: Duration,
    mut listener: TcpListener,
    router: Router,
    stop: impl Future<Output = ()>,
) {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new()).header_read_timeout(header_timeout);
    // Each connection holds a receiver until it ends.
    let (stopping, _) = watch::channel(());
    let mut stop = pin!(stop);
    loop {
        // As in `axum::serve`, this waits out errors such as too many open files.
        let (stream, _) = tokio::select! {
            accepted = Listener::accept(&mut listener) => accepted,
            () = &mut stop => break,
        };
        let cut = Cut::default();
        let router = TowerToHyperService::new(router.clone());
        let carried = cut.clone();
        let service = service_fn(move |mut request: Request<Incoming>| {
            request.extensions_mut().insert(carried.clone());
            router.call(request)
        });
        let connection = http.serve_connection(TokioIo::new(stream), service);
        let mut stopped = stopping.subscribe();
        tokio::spawn(async move {
            let mut connection = pin!(connection);
            // A failed connection is the client's trouble: nothing to report.
            tokio::select! {
                _ = connection.as_mut() => return,
                () = cut.0.notified() => return,
                _ = stopped.changed() => connection.as_mut().graceful_shutdown(),
            }
            tokio::select! {
                _ = connection => {}
                () = cut.0.notified() => {}
            }
        });
    }
    drop(listener);
    stopping.send_replace(());
    stopping.closed().await;
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    use axum::routing::get;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    use super::*;

    async fn connect(
        header_timeout: Duration,
        router: Router,
    ) -> (TcpStream, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let server = tokio::spawn(serve_within(header_timeout, listener, router, async {
            let _ = stopped.await;
        }));
        let stream = TcpStream::connect(address).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        (stream, stop, server)
    }

    /// Everything sent before the server closed the connection.
    async fn rest(mut stream: TcpStream) -> String {
        let read = tokio::task::spawn_blocking(move || {
            let mut all = String::new();
            stream.read_to_string(&mut all).expect("the connection was left open");
            all
        });
        read.await.unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn headers_that_never_finish_end_the_connection() {
        let (mut stream, _stop, _) = connect(Duration::from_millis(200), Router::new()).await;
        stream.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n").unwrap();
        assert!(!rest(stream).await.contains("200 OK"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn stopping_lets_a_request_finish_and_closes_idle_connections() {
        let slow = || async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            "done"
        };
        let router = Router::new().route("/", get(slow));
        let (mut stream, stop, server) = connect(HEADER_TIMEOUT, router).await;
        let idle = TcpStream::connect(stream.peer_addr().unwrap()).unwrap();
        idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(()).unwrap();
        assert!(rest(stream).await.ends_with("done"));
        assert_eq!(rest(idle).await, "");
        timeout(Duration::from_secs(5), server).await.unwrap().unwrap();
    }
}
