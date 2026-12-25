use crate::{CliError, Config};
use serde_json::Value;
use std::time::Duration;

/// One HTTP client for one panel. It follows no redirect, so the token cannot be sent to
/// another address.
pub struct Client {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Client {
    pub fn new(cfg: &Config) -> Result<Self, CliError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("qalaa-cli/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| CliError::Network(describe(&e)))?;
        Ok(Self {
            http,
            base: cfg.base().to_string(),
            token: cfg.token().to_string(),
        })
    }

    pub async fn get(&self, path: &str) -> Result<Value, CliError> {
        let req = self.http.get(format!("{}{path}", self.base));
        self.send(req).await.map(|(_, v)| v)
    }

    /// A GET with query parameters, which reqwest percent-encodes.
    pub async fn get_with(&self, path: &str, query: &[(&str, &str)]) -> Result<Value, CliError> {
        let req = self.http.get(format!("{}{path}", self.base)).query(query);
        self.send(req).await.map(|(_, v)| v)
    }

    /// Returns the status too: deploy answers 200 for a replay and 202 for a new run.
    pub async fn post(
        &self,
        path: &str,
        body: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<(u16, Value), CliError> {
        let mut req = self
            .http
            .post(format!("{}{path}", self.base))
            .header("Content-Type", "application/json")
            .body(body.to_string());
        if let Some(k) = idempotency_key {
            req = req.header("Idempotency-Key", k);
        }
        self.send(req).await
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<(u16, Value), CliError> {
        let resp = req
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| CliError::Network(describe(&e)))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| CliError::Network(describe(&e)))?;
        let Ok(json) = serde_json::from_str::<Value>(&text) else {
            return Err(CliError::NotApi(status));
        };
        if (200..300).contains(&status) {
            return Ok((status, json));
        }
        // `code` and `message` are fixed texts of the API: they never hold the token.
        let field = |k: &str| json["error"][k].as_str().unwrap_or("unknown").to_string();
        Err(CliError::Api {
            status,
            code: field("code"),
            message: field("message"),
        })
    }
}

/// The error and its causes, without the address (reqwest would add it to the text).
fn describe(e: &reqwest::Error) -> String {
    let mut out = e.to_string();
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        out.push_str(": ");
        out.push_str(&s.to_string());
        src = s.source();
    }
    out
}
