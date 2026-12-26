//! Certificates through ACME HTTP-01 (Let's Encrypt). The loop asks for a certificate for
//! every configured host that has none or is due for renewal, keeps the account key and
//! the certificates on the volume, and publishes a status file the panel reads.
//!
//! HTTP-01 answers are served by the proxy itself on port 80 from `Challenges`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier,
    LetsEncrypt, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use qalaa_core::proxy::config::{CertState, CertStatus, ProxyStatus};

use crate::certs::{CertDir, Validity};
use crate::files::write_atomic;
use crate::routes::RouteStore;

/// After a failed attempt a host waits this long. Let's Encrypt limits failed validations
/// to five per host per hour, so one try an hour never trips it.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(3600);
const PASS_EVERY: Duration = Duration::from_secs(30);

/// Token to key authorization for the HTTP-01 challenges in flight.
#[derive(Default)]
pub struct Challenges(RwLock<HashMap<String, String>>);

impl Challenges {
    pub fn set(&self, token: &str, key_authorization: &str) {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(token.to_owned(), key_authorization.to_owned());
    }

    pub fn remove(&self, token: &str) {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(token);
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(token)
            .cloned()
    }
}

/// The token is the part of the key authorization before the first dot.
pub fn token_of(key_authorization: &str) -> &str {
    key_authorization.split('.').next().unwrap_or("")
}

#[derive(Debug, Clone)]
pub struct AcmeConfig {
    pub directory: String,
    pub email: Option<String>,
    /// Let's Encrypt's subscriber agreement. The operator must accept it explicitly.
    pub tos_agreed: bool,
    /// A PEM file with the one root the CA directory is checked against, for a test CA such
    /// as Pebble. When set it replaces the built-in roots for the connection to the CA, so
    /// it is for tests only. Unset in production.
    pub ca_root: Option<String>,
}

impl AcmeConfig {
    pub fn from_env() -> Self {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Self {
            directory: get("QALAA_ACME_DIRECTORY")
                .unwrap_or_else(|| LetsEncrypt::Production.url().to_owned()),
            email: get("QALAA_ACME_EMAIL"),
            tos_agreed: matches!(get("QALAA_ACME_TOS_AGREED").as_deref(), Some("1" | "true")),
            ca_root: get("QALAA_ACME_CA_ROOT"),
        }
    }

    fn builder(&self) -> Result<AccountBuilder, String> {
        let built = match &self.ca_root {
            Some(path) => Account::builder_with_root(path),
            None => Account::builder(),
        };
        built.map_err(|e| e.to_string())
    }
}

async fn account(cfg: &AcmeConfig, dir: &CertDir) -> Result<Account, String> {
    let file = dir.account_file();
    if let Ok(text) = std::fs::read_to_string(&file) {
        let creds: AccountCredentials =
            serde_json::from_str(&text).map_err(|e| format!("account file: {e}"))?;
        return cfg
            .builder()?
            .from_credentials(creds)
            .await
            .map_err(|e| e.to_string());
    }
    let contact: Vec<String> = cfg.email.iter().map(|e| format!("mailto:{e}")).collect();
    let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, creds) = cfg
        .builder()?
        .create(
            &NewAccount {
                contact: &contact,
                terms_of_service_agreed: cfg.tos_agreed,
                only_return_existing: false,
            },
            cfg.directory.clone(),
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
    let json = serde_json::to_string(&creds).map_err(|e| e.to_string())?;
    // The account key is a secret: mode 600.
    write_atomic(&file, json.as_bytes(), true).map_err(|e| e.to_string())?;
    Ok(account)
}

/// One full order for one host. The HTTP-01 answers are removed again whatever happens.
async fn issue(
    account: &Account,
    host: &str,
    challenges: &Challenges,
) -> Result<(String, String), String> {
    let mut tokens = Vec::new();
    let result = order(account, host, challenges, &mut tokens).await;
    for t in &tokens {
        challenges.remove(t);
    }
    result
}

async fn order(
    account: &Account,
    host: &str,
    challenges: &Challenges,
    tokens: &mut Vec<String>,
) -> Result<(String, String), String> {
    let ids = [Identifier::Dns(host.to_owned())];
    let mut order = account
        .new_order(&NewOrder::new(&ids))
        .await
        .map_err(|e| e.to_string())?;
    let mut authorizations = order.authorizations();
    while let Some(next) = authorizations.next().await {
        let mut authz = next.map_err(|e| e.to_string())?;
        match authz.status {
            AuthorizationStatus::Pending => {}
            AuthorizationStatus::Valid => continue,
            _ => return Err("authorization is not usable".into()),
        }
        let mut challenge = authz
            .challenge(ChallengeType::Http01)
            .ok_or_else(|| "no http-01 challenge offered".to_owned())?;
        let ka = challenge.key_authorization().as_str().to_owned();
        let token = token_of(&ka).to_owned();
        challenges.set(&token, &ka);
        tokens.push(token);
        challenge.set_ready().await.map_err(|e| e.to_string())?;
    }
    let status = order
        .poll_ready(&RetryPolicy::default())
        .await
        .map_err(|e| e.to_string())?;
    if status != OrderStatus::Ready {
        return Err(format!("order ended as {status:?}"));
    }
    let key = order.finalize().await.map_err(|e| e.to_string())?;
    let chain = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .map_err(|e| e.to_string())?;
    Ok((chain, key))
}

/// Per-host results, turned into the file the panel reads.
#[derive(Default)]
pub struct Board {
    hosts: BTreeMap<String, CertStatus>,
    last_failure: HashMap<String, Instant>,
}

impl Board {
    fn set(
        &mut self,
        host: &str,
        state: CertState,
        validity: Option<Validity>,
        error: Option<String>,
    ) {
        self.hosts.insert(
            host.to_owned(),
            CertStatus {
                host: host.to_owned(),
                state,
                issued_at: validity.map(|v| v.not_before),
                expires_at: validity.map(|v| v.not_after),
                error,
            },
        );
    }

    /// A host with a recent failure is left alone until `RETRY_AFTER_FAILURE` passed.
    pub fn may_try(&self, host: &str, now: Instant) -> bool {
        self.last_failure
            .get(host)
            .is_none_or(|t| now.duration_since(*t) >= RETRY_AFTER_FAILURE)
    }

    pub fn failed(&mut self, host: &str, now: Instant, why: String) {
        self.last_failure.insert(host.to_owned(), now);
        self.set(host, CertState::Failed, None, Some(why));
    }

    pub fn valid(&mut self, host: &str, validity: Validity) {
        self.last_failure.remove(host);
        self.set(host, CertState::Valid, Some(validity), None);
    }

    pub fn pending(&mut self, host: &str) {
        self.set(host, CertState::Pending, None, None);
    }

    /// Only hosts still in the config are reported.
    pub fn snapshot(&self, version: u64, hosts: &[String]) -> ProxyStatus {
        ProxyStatus {
            config_version: version,
            certs: hosts
                .iter()
                .filter_map(|h| self.hosts.get(h).cloned())
                .collect(),
        }
    }
}

pub fn write_status(dir: &CertDir, status: &ProxyStatus) {
    match serde_json::to_string(status) {
        Ok(json) => {
            if let Err(e) = write_atomic(&dir.status_file(), json.as_bytes(), false) {
                tracing::error!("status file not written: {e}");
            }
        }
        Err(e) => tracing::error!("status not serialized: {e}"),
    }
}

/// Runs for ever. `on_issued` is called with the host after a certificate was stored, so
/// the TLS layer can load it.
#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
pub async fn run(
    store: Arc<RouteStore>,
    challenges: Arc<Challenges>,
    dir: CertDir,
    cfg: AcmeConfig,
    on_issued: impl Fn(&str) + Send + Sync,
) {
    let mut board = Board::default();
    let mut account_cache: Option<Account> = None;
    loop {
        let active = store.current();
        let mut hosts: Vec<String> = active.hosts().map(str::to_owned).collect();
        hosts.sort();
        // Version 0 means no route file has been loaded yet: that is not "no hosts", so
        // nothing is deleted until a real config is active.
        if active.version() > 0 {
            for host in dir.remove_unlisted(hosts.iter().map(String::as_str)) {
                tracing::info!("certificate removed for {host}: no longer in the route config");
            }
        }
        let now_sys = SystemTime::now();
        for host in &hosts {
            if !dir.needs_issue(host, now_sys) {
                if let Some(v) = dir.validity(host) {
                    board.valid(host, v);
                }
                continue;
            }
            if !cfg.tos_agreed {
                board.failed(
                    host,
                    Instant::now(),
                    "set QALAA_ACME_TOS_AGREED=1 to accept the CA terms".into(),
                );
                continue;
            }
            if !board.may_try(host, Instant::now()) {
                continue;
            }
            board.pending(host);
            write_status(&dir, &board.snapshot(active.version(), &hosts));
            if account_cache.is_none() {
                match account(&cfg, &dir).await {
                    Ok(a) => account_cache = Some(a),
                    Err(e) => {
                        tracing::error!("acme account failed: {e}");
                        board.failed(host, Instant::now(), format!("account: {e}"));
                        continue;
                    }
                }
            }
            let Some(acc) = account_cache.as_ref() else {
                continue;
            };
            match issue(acc, host, &challenges).await {
                Ok((chain, key)) => match dir.store(host, &chain, &key) {
                    Ok(()) => {
                        tracing::info!("certificate stored for {host}");
                        on_issued(host);
                        match dir.validity(host) {
                            Some(v) => board.valid(host, v),
                            None => board.failed(
                                host,
                                Instant::now(),
                                "stored certificate cannot be read".into(),
                            ),
                        }
                    }
                    Err(e) => board.failed(host, Instant::now(), format!("store: {e}")),
                },
                Err(e) => {
                    tracing::warn!("certificate for {host} failed: {e}");
                    board.failed(host, Instant::now(), e);
                }
            }
        }
        write_status(&dir, &board.snapshot(active.version(), &hosts));
        tokio::time::sleep(PASS_EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V: Validity = Validity {
        not_before: 1_900_000_000,
        not_after: 1_907_776_000,
    };

    #[test]
    fn a_missing_ca_root_file_is_an_error_not_a_fallback_to_the_public_roots() {
        let cfg = AcmeConfig {
            directory: "https://localhost:14000/dir".into(),
            email: None,
            tos_agreed: true,
            ca_root: Some("/nonexistent/qalaa-test-root.pem".into()),
        };
        assert!(cfg.builder().is_err());
    }

    #[test]
    fn challenge_token_is_the_part_before_the_dot() {
        assert_eq!(token_of("abc-DEF_1.thumbprint"), "abc-DEF_1");
        assert_eq!(token_of("nodot"), "nodot");
        assert_eq!(token_of(""), "");
    }

    #[test]
    fn challenges_are_served_until_removed() {
        let c = Challenges::default();
        assert!(c.get("t").is_none());
        c.set("t", "t.key");
        assert_eq!(c.get("t").as_deref(), Some("t.key"));
        c.remove("t");
        assert!(c.get("t").is_none());
    }

    #[test]
    fn a_failed_host_waits_an_hour_and_success_clears_it() {
        let mut b = Board::default();
        let t0 = Instant::now();
        assert!(b.may_try("a.example.com", t0));
        b.failed("a.example.com", t0, "boom".into());
        assert!(!b.may_try("a.example.com", t0 + Duration::from_secs(60)));
        assert!(b.may_try("a.example.com", t0 + RETRY_AFTER_FAILURE));
        b.valid("a.example.com", V);
        assert!(b.may_try("a.example.com", t0));
    }

    #[test]
    fn the_status_lists_only_hosts_still_configured() {
        let mut b = Board::default();
        b.pending("a.example.com");
        b.failed("gone.example.com", Instant::now(), "x".into());
        let s = b.snapshot(5, &["a.example.com".to_owned()]);
        assert_eq!(s.config_version, 5);
        assert_eq!(s.certs.len(), 1);
        assert_eq!(s.certs[0].state, CertState::Pending);
    }

    #[test]
    fn the_status_file_is_readable_by_the_panel_parser() {
        let d = crate::files::scratch_dir("status");
        let dir = CertDir::new(&d);
        let mut b = Board::default();
        b.valid("a.example.com", V);
        let s = b.snapshot(3, &["a.example.com".to_owned()]);
        assert_eq!(s.certs[0].expires_at, Some(V.not_after));
        write_status(&dir, &s);
        let text = std::fs::read_to_string(dir.status_file()).unwrap();
        assert_eq!(ProxyStatus::parse(&text), Some(s));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
