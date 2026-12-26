//! The panel's HTTP server, with limits on slow clients that `axum::serve` does not set.

use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, HttpBody};
use axum::extract::ConnectInfo;
use axum::{Extension, Router};
use futures_util::StreamExt;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

/// Limits on one client's hold over the server.
#[derive(Clone, Copy)]
pub struct Limits {
    /// Open HTTP connections. Further ones wait in the listen queue.
    pub connections: usize,
    /// For the request headers, and for an idle keep-alive connection.
    pub headers: Duration,
    /// For the whole request body.
    pub body: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 1024,
            headers: Duration::from_secs(30),
            body: Duration::from_secs(300),
        }
    }
}

/// Serves `app` until `stop` resolves, then waits for the open requests.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    limits: Limits,
    stop: impl Future<Output = ()>,
) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(limits.connections));
    // Dropped to tell every connection to finish.
    let (open, closing) = watch::channel(());
    let mut stop = pin!(stop);
    loop {
        let (stream, addr, slot) = tokio::select! {
            () = &mut stop => break,
            next = accept(&listener, &slots) => next?,
        };
        let service = app
            .clone()
            .layer(axum::middleware::map_request_with_state(
                limits.body,
                deadline,
            ))
            .layer(Extension(ConnectInfo::<SocketAddr>(addr)));
        let conn = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(limits.headers)
            .serve_connection(TokioIo::new(stream), TowerToHyperService::new(service))
            .with_upgrades();
        let mut closing = closing.clone();
        tokio::spawn(async move {
            let mut conn = pin!(conn);
            let ended = tokio::select! {
                ended = conn.as_mut() => ended,
                _ = closing.changed() => {
                    conn.as_mut().graceful_shutdown();
                    conn.await
                }
            };
            if let Err(e) = ended {
                tracing::debug!("connection ended: {e}");
            }
            drop(slot);
        });
    }
    drop(listener);
    drop(open);
    // Every slot is back once the last connection has ended.
    let all = u32::try_from(limits.connections).unwrap_or(u32::MAX);
    let _ = slots.acquire_many(all).await;
    Ok(())
}

async fn accept(
    listener: &TcpListener,
    slots: &Arc<Semaphore>,
) -> io::Result<(
    tokio::net::TcpStream,
    SocketAddr,
    tokio::sync::OwnedSemaphorePermit,
)> {
    let slot = slots
        .clone()
        .acquire_owned()
        .await
        .map_err(io::Error::other)?;
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => return Ok((stream, addr, slot)),
            // Usually out of file descriptors: wait for some to close.
            Err(e) => {
                tracing::error!("accept failed: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// Fails the request body if it has not arrived within `limit`.
async fn deadline(
    axum::extract::State(limit): axum::extract::State<Duration>,
    req: axum::extract::Request,
) -> axum::extract::Request {
    if req.body().is_end_stream() {
        return req;
    }
    let (parts, body) = req.into_parts();
    let end = Instant::now() + limit;
    let stream =
        futures_util::stream::unfold(Some(body.into_data_stream()), move |body| async move {
            let mut body = body?;
            match tokio::time::timeout_at(end, body.next()).await {
                Ok(Some(chunk)) => Some((chunk.map_err(io::Error::other), Some(body))),
                Ok(None) => None,
                Err(_) => Some((Err(io::ErrorKind::TimedOut.into()), None)),
            }
        });
    axum::extract::Request::from_parts(parts, Body::from_stream(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::{get, post};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn start() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app =
            Router::new()
                .route(
                    "/",
                    get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move {
                        peer.ip().to_string()
                    }),
                )
                .route("/", post(|body: String| async move { body }));
        let limits = Limits {
            connections: 2,
            headers: Duration::from_millis(300),
            body: Duration::from_millis(300),
        };
        tokio::spawn(serve(listener, app, limits, std::future::pending()));
        addr
    }

    /// Sends `request` and returns everything read until the server closes.
    async fn exchange(addr: SocketAddr, request: &str) -> String {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        tokio::time::timeout(Duration::from_secs(5), c.read_to_string(&mut answer))
            .await
            .expect("the server must close the connection")
            .unwrap();
        answer
    }

    #[tokio::test]
    async fn serves_with_the_peer_address_and_passes_a_body_on() {
        let addr = start().await;
        let get = "GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
        assert!(exchange(addr, get).await.ends_with("127.0.0.1"));
        let post = "POST / HTTP/1.1\r\nhost: x\r\ncontent-type: text/plain\r\n\
                    content-length: 5\r\nconnection: close\r\n\r\nhello";
        assert!(exchange(addr, post).await.ends_with("hello"));
    }

    #[tokio::test]
    async fn stop_ends_the_server_even_with_an_idle_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(listener, Router::new(), Limits::default(), async {
            let _ = rx.await;
        }));
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
            .await
            .unwrap();
        assert!(c.read(&mut [0u8; 512]).await.unwrap() > 0);
        tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("an idle connection must not hold the stop")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn slow_clients_are_cut_off_and_free_their_slots() {
        let addr = start().await;
        // More silent clients than slots: each is closed, so the last one still gets in.
        let half = "GET / HTTP/1.1\r\nhost:";
        let (a, b) = tokio::join!(exchange(addr, half), exchange(addr, ""));
        assert!(!a.contains("200"), "{a}");
        assert!(!b.contains("200"), "{b}");
        let short = "POST / HTTP/1.1\r\nhost: x\r\ncontent-type: text/plain\r\n\
                     content-length: 50\r\nconnection: close\r\n\r\nhello";
        let answer = exchange(addr, short).await;
        assert!(!answer.starts_with("HTTP/1.1 200"), "{answer}");
    }
}
