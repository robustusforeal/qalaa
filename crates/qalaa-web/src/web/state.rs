//! Shared application state and configuration.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::auth::ratelimit::FailureLimiter;
use sqlx::PgPool;
use uuid::Uuid;

use super::alerts::Alerts;

#[derive(Debug, Clone)]
pub struct Config {
    /// `Secure` flag on cookies. May only be off when listening on loopback.
    pub cookie_secure: bool,
    /// Take the client IP from the right-most `X-Forwarded-For` entry (one proxy).
    pub trust_proxy: bool,
    pub idle_timeout: Duration,
    pub absolute_timeout: Duration,
    pub invite_ttl: Duration,
    /// Builds that may run at once, across apps. One build per app at a time regardless.
    pub build_concurrency: usize,
    /// The panel's own SSH private key. Created on first need; the one path everything uses.
    pub ssh_key_path: PathBuf,
    /// `QALAA_DEMO`: public read-only demo. See docs/demo.md.
    pub demo: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            cookie_secure: true,
            trust_proxy: false,
            idle_timeout: Duration::from_secs(30 * 60),
            absolute_timeout: Duration::from_secs(12 * 3600),
            invite_ttl: Duration::from_secs(72 * 3600),
            build_concurrency: 2,
            ssh_key_path: PathBuf::from(qalaa_ssh::DEFAULT_PANEL_KEY),
            demo: false,
        }
    }
}

/// Unset or blank gives the default. The error names the variable, never the value.
fn parse_bool(name: &str, text: Option<&str>, default: bool) -> Result<bool, String> {
    let Some(text) = text.map(|t| t.trim().to_ascii_lowercase()) else {
        return Ok(default);
    };
    match text.as_str() {
        "" => Ok(default),
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => Err(format!(
            "{name} is not a recognised yes/no value (use 1, true, yes, 0, false or no)"
        )),
    }
}

fn env_bool(name: &str, default: bool) -> Result<bool, String> {
    match std::env::var(name) {
        Ok(v) => parse_bool(name, Some(&v), default),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(std::env::VarError::NotUnicode(_)) => parse_bool(name, Some("\u{fffd}"), default),
    }
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Ok(Self {
            cookie_secure: env_bool("QALAA_COOKIE_SECURE", true)?,
            trust_proxy: env_bool("QALAA_TRUST_PROXY", false)?,
            demo: env_bool("QALAA_DEMO", false)?,
            build_concurrency: std::env::var("QALAA_BUILD_CONCURRENCY")
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .map_or(2, |n| n.clamp(1, 8)),
            ssh_key_path: std::env::var("QALAA_SSH_KEY_PATH")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map_or_else(
                    || PathBuf::from(qalaa_ssh::DEFAULT_PANEL_KEY),
                    PathBuf::from,
                ),
            ..Self::default()
        })
    }

    /// Insecure cookies are a localhost development convenience only.
    pub fn validate(&self, bind: SocketAddr) -> Result<(), String> {
        if !self.cookie_secure && !bind.ip().is_loopback() {
            return Err(
                "QALAA_COOKIE_SECURE=false is only allowed when QALAA_BIND is a loopback address"
                    .into(),
            );
        }
        Ok(())
    }
}

/// One lock per server: proxy config changes for a server run one at a time, so two
/// changes never build their config from the same stale state. Qalaa runs as a single
/// instance, so an in-process lock is enough.
#[derive(Default)]
pub struct ProxyLocks(std::sync::Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>);

impl ProxyLocks {
    pub async fn lock(&self, server: Uuid) -> tokio::sync::OwnedMutexGuard<()> {
        let m = {
            let mut map = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.entry(server).or_default().clone()
        };
        m.lock_owned().await
    }

    /// The lock if it is free right now, `None` if someone holds it.
    pub fn try_lock(&self, key: Uuid) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let m = {
            let mut map = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.entry(key).or_default().clone()
        };
        m.try_lock_owned().ok()
    }
}

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub vault: Arc<SecretBox>,
    pub account_limiter: Arc<FailureLimiter>,
    pub ip_limiter: Arc<FailureLimiter>,
    pub cfg: Arc<Config>,
    pub proxy_locks: Arc<ProxyLocks>,
    /// One lock per app, held while its container is restarted by hand.
    pub app_locks: Arc<ProxyLocks>,
    pub alerts: Arc<Alerts>,
    /// Failed webhook attempts per client address. A verified delivery gives its slot back.
    pub hook_limiter: Arc<FailureLimiter>,
    /// Failed API bearer attempts per client address. A verified token gives its slot back.
    pub api_limiter: Arc<FailureLimiter>,
    /// Requests per client address to the public status page.
    pub status_limiter: Arc<FailureLimiter>,
    /// Searches per signed-in user.
    pub search_limiter: Arc<FailureLimiter>,
    /// Requests per client address in demo mode.
    pub demo_limiter: Arc<FailureLimiter>,
    /// Wakes the build worker when a build is queued.
    pub build_wake: Arc<tokio::sync::Notify>,
    /// Wakes the backup worker when a backup, drill or audit export is requested.
    pub backup_wake: Arc<tokio::sync::Notify>,
    /// Wakes the job, cleanup and security worker when a run is requested.
    pub ops_wake: Arc<tokio::sync::Notify>,
    /// Terminal sessions that may be open at once.
    pub terminal_slots: Arc<tokio::sync::Semaphore>,
}

/// More than this many open terminals at once is a script, not a person.
const TERMINAL_SESSIONS: usize = 4;

impl AppState {
    /// Alerts start off. `with_alerts` turns them on from the environment settings.
    pub fn new(pool: PgPool, vault: SecretBox, cfg: Config) -> Self {
        let window = Duration::from_secs(15 * 60);
        Self {
            pool,
            vault: Arc::new(vault),
            account_limiter: Arc::new(FailureLimiter::new(5, window)),
            ip_limiter: Arc::new(FailureLimiter::new(20, window)),
            cfg: Arc::new(cfg),
            proxy_locks: Arc::new(ProxyLocks::default()),
            app_locks: Arc::new(ProxyLocks::default()),
            alerts: Arc::new(Alerts::disabled()),
            hook_limiter: Arc::new(FailureLimiter::new(10, window)),
            api_limiter: Arc::new(FailureLimiter::new(20, window)),
            status_limiter: Arc::new(FailureLimiter::new(60, Duration::from_secs(60))),
            search_limiter: Arc::new(FailureLimiter::new(60, Duration::from_secs(60))),
            demo_limiter: Arc::new(FailureLimiter::new(240, Duration::from_secs(60))),
            build_wake: Arc::new(tokio::sync::Notify::new()),
            backup_wake: Arc::new(tokio::sync::Notify::new()),
            ops_wake: Arc::new(tokio::sync::Notify::new()),
            terminal_slots: Arc::new(tokio::sync::Semaphore::new(TERMINAL_SESSIONS)),
        }
    }

    #[must_use]
    pub fn with_alerts(self, alerts: Alerts) -> Self {
        Self {
            alerts: Arc::new(alerts),
            ..self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insecure_cookies_only_on_loopback() {
        let c = Config {
            cookie_secure: false,
            ..Config::default()
        };
        assert!(c.validate("127.0.0.1:3000".parse().unwrap()).is_ok());
        assert!(c.validate("0.0.0.0:3000".parse().unwrap()).is_err());
        assert!(
            Config::default()
                .validate("0.0.0.0:3000".parse().unwrap())
                .is_ok()
        );
    }

    #[test]
    fn unset_or_blank_gives_the_default() {
        for default in [true, false] {
            assert_eq!(parse_bool("X", None, default), Ok(default));
            assert_eq!(parse_bool("X", Some(""), default), Ok(default));
            assert_eq!(parse_bool("X", Some("  \t"), default), Ok(default));
        }
    }

    #[test]
    fn known_words_are_trimmed_and_case_insensitive() {
        for t in ["1", "true", "yes", " True ", "YES"] {
            assert_eq!(parse_bool("X", Some(t), false), Ok(true), "{t}");
        }
        for f in ["0", "false", "no", " False\n", "NO"] {
            assert_eq!(parse_bool("X", Some(f), true), Ok(false), "{f}");
        }
    }

    #[test]
    fn a_typo_is_refused_naming_the_variable_but_not_the_value() {
        let e = parse_bool("QALAA_TRUST_PROXY", Some("ture"), false).unwrap_err();
        assert!(
            e.contains("QALAA_TRUST_PROXY") && !e.contains("ture"),
            "{e}"
        );
    }
}
