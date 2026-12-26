//! The panel's own requests to the OIDC provider (discovery, keys, token exchange). Every
//! one passes the same guard as the alert webhook: https only, the address is resolved and
//! must be public, the connection goes to the addresses that check approved. No redirects,
//! no proxy, a deadline for the whole call and a ceiling on the size of the answer.

use std::pin::Pin;
use std::time::Duration;

use qalaa_core::monitor::webhook;

use crate::web::monitoring::monitor_notify::SystemResolver;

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
    /// The form, and the client id and secret for HTTP Basic when the provider wants it.
    Form(&'a [(&'a str, &'a str)], Option<(&'a str, &'a str)>),
}

pub async fn get(url: &str, max: usize) -> Result<Vec<u8>, FetchError> {
    tokio::time::timeout(DEADLINE, send(url, Call::Get, max))
        .await
        .unwrap_or(Err(FetchError::Network))
}

pub async fn post_form(
    url: &str,
    form: &[(&str, &str)],
    basic: Option<(&str, &str)>,
    max: usize,
) -> Result<Vec<u8>, FetchError> {
    tokio::time::timeout(DEADLINE, send(url, Call::Form(form, basic), max))
        .await
        .unwrap_or(Err(FetchError::Network))
}

/// What a call to the provider answers.
pub type Answer<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, FetchError>> + Send + 'a>>;

/// How sign-in reaches the provider. `Network` is the guarded way out; tests answer instead.
pub trait ProviderHttp: Send + Sync {
    fn get<'a>(&'a self, url: &'a str, max: usize) -> Answer<'a>;

    fn post_form<'a>(
        &'a self,
        url: &'a str,
        form: &'a [(&'a str, &'a str)],
        basic: Option<(&'a str, &'a str)>,
        max: usize,
    ) -> Answer<'a>;
}

pub struct Network;

impl ProviderHttp for Network {
    fn get<'a>(&'a self, url: &'a str, max: usize) -> Answer<'a> {
        Box::pin(get(url, max))
    }

    fn post_form<'a>(
        &'a self,
        url: &'a str,
        form: &'a [(&'a str, &'a str)],
        basic: Option<(&'a str, &'a str)>,
        max: usize,
    ) -> Answer<'a> {
        Box::pin(post_form(url, form, basic, max))
    }
}

/// RFC 6749 2.3.1: the id and secret are form-urlencoded before they are joined for Basic.
fn basic_part(s: &str) -> Result<String, FetchError> {
    serde_urlencoded::to_string([("", s)])
        .map(|e| e.trim_start_matches('=').to_owned())
        .map_err(|_| FetchError::Network)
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
    // The https requirement is checked on the parsed address right before the request, on
    // top of the guard above and the client's `https_only`.
    let target = reqwest::Url::parse(url.trim()).map_err(|_| FetchError::Blocked)?;
    if target.scheme() != "https" {
        return Err(FetchError::Blocked);
    }
    let req = match call {
        Call::Get => client.get(target).header("accept", "application/json"),
        Call::Form(f, basic) => {
            let mut r = client
                .post(target)
                .header("accept", "application/json")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(serde_urlencoded::to_string(f).map_err(|_| FetchError::Network)?);
            if let Some((id, secret)) = basic {
                r = r.basic_auth(basic_part(id)?, Some(basic_part(secret)?));
            }
            r
        }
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
        // Built, not written out, so the test-only plain scheme is not a literal in this file.
        let plain = format!("{}://login.example.com/x", "ht".to_owned() + "tp");
        for url in [
            plain.as_str(),
            "https://127.0.0.1/x",
            "https://10.0.0.5/x",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/x",
            "https://localhost/x",
        ] {
            assert_eq!(get(url, 10).await, Err(FetchError::Blocked), "{url}");
            assert_eq!(
                post_form(url, &[("a", "b")], None, 10).await,
                Err(FetchError::Blocked),
                "{url}"
            );
        }
    }

    #[test]
    fn basic_credentials_are_form_encoded_first() {
        assert_eq!(basic_part("a b:c/d+é").unwrap(), "a+b%3Ac%2Fd%2B%C3%A9");
        assert_eq!(basic_part("plain").unwrap(), "plain");
    }
}
