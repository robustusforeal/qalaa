//! The panel's own requests to the OIDC provider (discovery, keys, token exchange). Every
//! one passes the same guard as the alert webhook: https only, the address is resolved and
//! must be public, the connection goes to the addresses that check approved. No redirects,
//! no proxy, a deadline for the whole call and a ceiling on the size of the answer.

use std::time::Duration;

use qalaa_core::monitor::webhook;

use super::monitor_notify::SystemResolver;

const DEADLINE: Duration = Duration::from_secs(10);
/// Discovery documents and key sets are small; this is generous.
pub const MAX_DOCUMENT: usize = 256 * 1024;
/// A token response holds a few short strings.
pub const MAX_TOKEN_RESPONSE: usize = 64 * 1024;

/// Why a call failed. Fixed words only: never the address, never what the provider sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchError {
    Blocked,
    Network,
    Status,
    TooLarge,
}

impl FetchError {
    pub fn code(self) -> &'static str {
        match self {
            FetchError::Blocked => "provider_address_refused",
            FetchError::Network => "provider_unreachable",
            FetchError::Status => "provider_status",
            FetchError::TooLarge => "provider_answer_too_large",
        }
    }
}

enum Call<'a> {
    Get,
    Form(&'a [(&'a str, &'a str)]),
}

pub async fn get(url: &str, max: usize) -> Result<Vec<u8>, FetchError> {
    tokio::time::timeout(DEADLINE, send(url, Call::Get, max))
        .await
        .unwrap_or(Err(FetchError::Network))
}

pub async fn post_form(
    url: &str,
    form: &[(&str, &str)],
    max: usize,
) -> Result<Vec<u8>, FetchError> {
    tokio::time::timeout(DEADLINE, send(url, Call::Form(form), max))
        .await
        .unwrap_or(Err(FetchError::Network))
}

async fn send(url: &str, call: Call<'_>, max: usize) -> Result<Vec<u8>, FetchError> {
    qalaa_core::egress::check().map_err(|_| FetchError::Blocked)?;
    let (parsed, addrs) = webhook::check(url, &SystemResolver)
        .await
        .map_err(|_| FetchError::Blocked)?;
    let mut b = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(true)
        .timeout(DEADLINE)
        .connect_timeout(Duration::from_secs(5))
        .user_agent("qalaa-oidc");
    if parsed.literal.is_none() {
        b = b.resolve_to_addrs(&parsed.host, &addrs);
    }
    let client = b.build().map_err(|_| FetchError::Network)?;
    let req = match call {
        Call::Get => client.get(url.trim()).header("accept", "application/json"),
        Call::Form(f) => client
            .post(url.trim())
            .header("accept", "application/json")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(serde_urlencoded::to_string(f).map_err(|_| FetchError::Network)?),
    };
    let mut resp = req.send().await.map_err(|_| FetchError::Network)?;
    if resp.status().as_u16() != 200 {
        return Err(FetchError::Status);
    }
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(FetchError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| FetchError::Network)? {
        if body.len() + chunk.len() > max {
            return Err(FetchError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn plain_http_and_private_addresses_are_refused_before_any_connection() {
        for url in [
            "http://login.example.com/x",
            "https://127.0.0.1/x",
            "https://10.0.0.5/x",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/x",
            "https://localhost/x",
        ] {
            assert_eq!(get(url, 10).await, Err(FetchError::Blocked), "{url}");
            assert_eq!(
                post_form(url, &[("a", "b")], 10).await,
                Err(FetchError::Blocked),
                "{url}"
            );
        }
    }
}
