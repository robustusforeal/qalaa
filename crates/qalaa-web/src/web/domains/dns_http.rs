//! The call to the DNS provider. The same guard as the other outgoing requests: https only,
//! a public address that the connection is pinned to, no redirects, no proxy, one deadline
//! and a cap on the answer. The token goes in the header and nowhere else.

use std::time::Duration;

use qalaa_core::monitor::webhook;
use qalaa_core::proxy::cloudflare::{API_BASE, ApiError, Method, Request, append_capped};
use qalaa_core::secret::Secret;

use crate::web::monitoring::monitor_notify::SystemResolver;

const DEADLINE: Duration = Duration::from_secs(10);

/// The HTTP status and the body. A refusal by the API is an answer, read by the caller.
pub async fn send(req: &Request, token: &Secret) -> Result<(u16, Vec<u8>), ApiError> {
    tokio::time::timeout(DEADLINE, attempt(req, token))
        .await
        .unwrap_or(Err(ApiError::Unreachable))
}

async fn attempt(req: &Request, token: &Secret) -> Result<(u16, Vec<u8>), ApiError> {
    qalaa_core::egress::check().map_err(|_| ApiError::Blocked)?;
    let url = format!("{API_BASE}{}", req.path, API_BASE = API_BASE);
    let (parsed, addrs) = webhook::check(&url, &SystemResolver)
        .await
        .map_err(|_| ApiError::Blocked)?;
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(true)
        .timeout(DEADLINE)
        .connect_timeout(Duration::from_secs(5))
        .user_agent("qalaa-dns");
    if parsed.literal.is_none() {
        b = b.resolve_to_addrs(&parsed.host, &addrs);
    }
    let client = b.build().map_err(|_| ApiError::Unreachable)?;
    let mut out = match req.method {
        Method::Get => client.get(url),
        Method::Post => client.post(url),
        Method::Patch => client.patch(url),
        Method::Delete => client.delete(url),
    }
    .bearer_auth(token.expose());
    if let Some(body) = &req.body {
        out = out
            .header("content-type", "application/json")
            .body(body.clone());
    }
    let mut resp = out.send().await.map_err(|_| ApiError::Unreachable)?;
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| ApiError::Unreachable)? {
        if !append_capped(&mut body, &chunk) {
            return Err(ApiError::TooLarge);
        }
    }
    Ok((resp.status().as_u16(), body))
}
