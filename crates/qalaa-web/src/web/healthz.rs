//! `GET /healthz`: lets a container platform tell a hung panel from a healthy one. It sits
//! outside the session and CSRF middleware (no cookie in, none out) and answers with a fixed
//! body: no version, no host names, no error text. 200 when a trivial query works, 503 otherwise.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::web::state::AppState;

const DB_TIMEOUT: Duration = Duration::from_secs(3);

fn answer(status: StatusCode, body: &'static str) -> Response {
    let mut r = (status, body).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub async fn get(State(st): State<AppState>) -> Response {
    let probe = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&st.pool);
    match tokio::time::timeout(DB_TIMEOUT, probe).await {
        Ok(Ok(1)) => answer(StatusCode::OK, r#"{"status":"ok"}"#),
        _ => {
            tracing::warn!("health check failed: the database did not answer");
            answer(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"status":"unavailable"}"#,
            )
        }
    }
}

/// Where `qalaa-web --healthcheck` connects: `QALAA_BIND`, with a wildcard address replaced by
/// the loopback address of the same family.
pub fn check_target(bind: SocketAddr) -> SocketAddr {
    let ip = match bind.ip() {
        IpAddr::V4(a) if a.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(a) if a.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    };
    SocketAddr::new(ip, bind.port())
}

/// True when the raw HTTP answer starts with a 200 status line.
pub fn is_ok_answer(raw: &[u8]) -> bool {
    raw.starts_with(b"HTTP/1.1 200 ") || raw.starts_with(b"HTTP/1.0 200 ")
}

/// Most bytes read while looking for the end of the status line.
const STATUS_LINE_CAP: usize = 256;

/// Reads until the first `\r\n` (the end of the status line), end of stream, or the cap.
/// One `read` can return a partial line, so a single call is not enough.
pub async fn read_status_line<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut got = Vec::new();
    let mut buf = [0u8; 64];
    while got.len() < STATUS_LINE_CAP && !got.windows(2).any(|w| w == b"\r\n") {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    Ok(got)
}

/// The `--healthcheck` flag: one request to `/healthz`, true on 200. Plain TCP and HTTP/1.1 so
/// it needs no client library and works in an image without a shell.
pub async fn probe(bind: SocketAddr) -> bool {
    use tokio::io::AsyncWriteExt;
    let run = async {
        let mut s = tokio::net::TcpStream::connect(check_target(bind)).await?;
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let line = read_status_line(&mut s).await?;
        Ok::<bool, std::io::Error>(is_ok_answer(&line))
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(5), run).await,
        Ok(Ok(true))
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_wildcard_bind_is_checked_on_loopback_of_the_same_family() {
        let t = |s: &str| check_target(s.parse().unwrap()).to_string();
        assert_eq!(t("0.0.0.0:3000"), "127.0.0.1:3000");
        assert_eq!(t("[::]:3000"), "[::1]:3000");
        assert_eq!(t("127.0.0.1:8080"), "127.0.0.1:8080");
        assert_eq!(t("10.0.0.5:3000"), "10.0.0.5:3000");
    }

    #[tokio::test]
    async fn a_status_line_split_across_reads_is_still_read_whole() {
        use tokio::io::AsyncWriteExt;
        let (mut tx, mut rx) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            for part in [&b"HTTP/1"[..], b".1 20", b"0 OK\r", b"\nrest"] {
                tx.write_all(part).await.unwrap();
                tx.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let line = read_status_line(&mut rx).await.unwrap();
        writer.await.unwrap();
        assert!(is_ok_answer(&line));
        // End of stream before a full line: what was read is returned, and is not a 200.
        let mut short: &[u8] = b"HTTP/1.1 50";
        assert!(!is_ok_answer(&read_status_line(&mut short).await.unwrap()));
    }

    #[test]
    fn only_a_200_status_line_counts() {
        assert!(is_ok_answer(b"HTTP/1.1 200 OK\r\n"));
        assert!(!is_ok_answer(b"HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(!is_ok_answer(b"HTTP/1.1 200"));
        assert!(!is_ok_answer(b""));
    }
}
