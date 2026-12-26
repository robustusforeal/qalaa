//! Shared application state and configuration.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::auth::ratelimit::FailureLimiter;
use sqlx::PgPool;
use uuid::Uuid;

use super::alerts::Alerts;
use super::tasks::Tasks;

#[derive(Debug, Clone)]
pub struct Config {
    /// `Secure` flag on cookies. May only be off when listening on loopback.
    pub cookie_secure: bool,
    /// Take the client IP from the right-most `X-Forwarded-For` entry (one proxy).
    pub trust_proxy: bool,
    pub idle_timeout: Duration,
    pub absolute_timeout: Duration,
    pub invite_ttl: Duration,
    /// `QALAA_RECORDING_RETENTION_DAYS`: terminal recordings older than this are deleted.
    /// `None` keeps them until an Owner deletes them.
    pub recording_retention_days: Option<u32>,
    /// `QALAA_HISTORY_RETENTION_DAYS`: deploy, build and cleanup history older than this is
    /// removed. `None` (the value `0`) keeps everything.
    pub history_retention_days: Option<u32>,
    /// Builds that may run at once, across apps. One build per app at a time regardless.
    pub build_concurrency: usize,
    /// The panel's own SSH private key. Created on first need; the one path everything uses.
    pub ssh_key_path: PathBuf,
    /// `QALAA_SSH_KEY_PASSPHRASE_FILE`: a file that holds the passphrase of the SSH private
    /// keys. Only the path is kept here; the file is read when a connection opens a key.
    pub ssh_key_passphrase_file: Option<PathBuf>,
    /// `QALAA_DEMO`: public read-only demo. See docs/demo.md.
    pub demo: bool,
    /// `QALAA_SCANNER_IMAGE`: the pinned image (`repo@sha256:...`) that scans images for
    /// known vulnerabilities on the target server. Unset means no scan can run.
    pub scanner_image: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            cookie_secure: true,
            trust_proxy: false,
            idle_timeout: Duration::from_secs(30 * 60),
            absolute_timeout: Duration::from_secs(12 * 3600),
            invite_ttl: Duration::from_secs(72 * 3600),
            recording_retention_days: None,
            history_retention_days: Some(qalaa_core::history::DEFAULT_RETENTION_DAYS),
            build_concurrency: 2,
            ssh_key_path: PathBuf::from(qalaa_ssh::DEFAULT_PANEL_KEY),
            ssh_key_passphrase_file: None,
            demo: false,
            scanner_image: None,
        }
    }
}

const SCANNER_IMAGE_VAR: &str = "QALAA_SCANNER_IMAGE";

/// Unset or blank means no scanner. Anything else must be a digest-pinned image reference,
/// so a moving tag can never decide what scans an image. The error never repeats the value.
fn scanner_from(name: &str, value: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let pinned = raw.split_once('@').is_some_and(|(repo, digest)| {
        qalaa_core::deploy::ImageRepo::parse(repo).is_ok()
            && qalaa_core::deploy::Digest::parse(digest).is_ok()
    });
    if pinned {
        Ok(Some(raw.to_owned()))
    } else {
        Err(format!(
            "{name} must be an image pinned by digest (repo@sha256:...)"
        ))
    }
}

fn scanner_from_env() -> Result<Option<String>, String> {
    match std::env::var(SCANNER_IMAGE_VAR) {
        Ok(v) => scanner_from(SCANNER_IMAGE_VAR, Some(&v)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{SCANNER_IMAGE_VAR} is not valid text"))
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

/// Unset or blank gives the default. Anything else must be a whole number in `min..=max`.
/// The error names the variable and the bounds, never the value.
fn parse_bounded(
    name: &str,
    text: Option<&str>,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    let Some(text) = text.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(default);
    };
    match text.parse::<u64>() {
        Ok(n) if (min..=max).contains(&n) => Ok(n),
        _ => Err(format!("{name} must be a whole number from {min} to {max}")),
    }
}

fn env_bounded(name: &str, default: u64, min: u64, max: u64) -> Result<u64, String> {
    match std::env::var(name) {
        Ok(v) => parse_bounded(name, Some(&v), default, min, max),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(std::env::VarError::NotUnicode(_)) => {
            parse_bounded(name, Some("\u{fffd}"), default, min, max)
        }
    }
}

/// Unset or blank gives the default, `0` keeps everything.
fn history_retention(value: Option<&str>) -> Result<Option<u32>, String> {
    use qalaa_core::history::{DEFAULT_RETENTION_DAYS, MAX_RETENTION_DAYS, MIN_RETENTION_DAYS};
    match value.map(str::trim) {
        None | Some("") => Ok(Some(DEFAULT_RETENTION_DAYS)),
        Some("0") => Ok(None),
        Some(v) => v
            .parse()
            .ok()
            .filter(|d| (MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(d))
            .map(Some)
            .ok_or_else(|| {
                format!(
                    "QALAA_HISTORY_RETENTION_DAYS must be 0 or a whole number from \
                     {MIN_RETENTION_DAYS} to {MAX_RETENTION_DAYS}"
                )
            }),
    }
}

/// Unset or blank means off (`None`). Anything else must be a whole number in `min..=max`.
fn env_optional_bounded(name: &str, min: u64, max: u64) -> Result<Option<u64>, String> {
    let raw = match std::env::var(name) {
        Ok(v) => v,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => "\u{fffd}".to_owned(),
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    parse_bounded(name, Some(&raw), min, min, max).map(Some)
}

const PASSPHRASE_FILE_VAR: &str = "QALAA_SSH_KEY_PASSPHRASE_FILE";

/// Unset or blank means no passphrase. A file that cannot be read or is empty stops the
/// start, so a typo shows at once and not at the first deploy. Like the other `_FILE`
/// variables there is no mode check (container secrets are often 0444), but a file that
/// other users can read is logged. Errors name the variable, never the path or the content.
fn passphrase_file_from(name: &str, value: Option<&str>) -> Result<Option<PathBuf>, String> {
    let Some(raw) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let path = PathBuf::from(raw);
    let text = std::fs::read_to_string(&path)
        .map_err(|_| format!("{name} names a file that cannot be read"))?;
    if text.trim_end_matches(['\n', '\r']).is_empty() {
        return Err(format!("{name} names an empty file"));
    }
    warn_if_open(name, &path);
    Ok(Some(path))
}

fn passphrase_file_from_env() -> Result<Option<PathBuf>, String> {
    match std::env::var(PASSPHRASE_FILE_VAR) {
        Ok(v) => passphrase_file_from(PASSPHRASE_FILE_VAR, Some(&v)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{PASSPHRASE_FILE_VAR} is not valid text"))
        }
    }
}

#[cfg(unix)]
fn warn_if_open(name: &str, path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path)
        && meta.permissions().mode() & 0o077 != 0
    {
        tracing::warn!("the file named by {name} can be read by other users: run chmod 600 on it");
    }
}

#[cfg(not(unix))]
fn warn_if_open(_name: &str, _path: &std::path::Path) {}

/// Session idle limit in minutes: default and bounds.
const IDLE_MINUTES: (u64, u64, u64) = (30, 5, 120);
/// Session absolute limit in hours: default and bounds.
const MAX_HOURS: (u64, u64, u64) = (12, 1, 24);

/// Holds a builder's one preview place; dropping it frees the place.
pub struct PreviewSlot {
    previews: Arc<Mutex<HashSet<Uuid>>>,
    builder: Uuid,
}

impl Drop for PreviewSlot {
    fn drop(&mut self) {
        self.previews
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.builder);
    }
}

impl AppState {
    /// Seconds since the monitor last finished a reading; `None` where it does not run.
    pub fn monitor_age(&self, now: i64) -> Option<i64> {
        Some(self.monitor_seen.load(Ordering::Relaxed))
            .filter(|seen| *seen > 0)
            .map(|seen| (now - seen).max(0))
    }

    /// `None` while another preview runs on this builder.
    pub fn try_preview(&self, builder: Uuid) -> Option<PreviewSlot> {
        let free = self
            .previews
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(builder);
        free.then(|| PreviewSlot {
            previews: self.previews.clone(),
            builder,
        })
    }
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let (idle, idle_min, idle_max) = IDLE_MINUTES;
        let (hours, hours_min, hours_max) = MAX_HOURS;
        Ok(Self {
            idle_timeout: Duration::from_secs(
                env_bounded("QALAA_SESSION_IDLE_MINUTES", idle, idle_min, idle_max)? * 60,
            ),
            absolute_timeout: Duration::from_secs(
                env_bounded("QALAA_SESSION_MAX_HOURS", hours, hours_min, hours_max)? * 3600,
            ),
            recording_retention_days: env_optional_bounded(
                "QALAA_RECORDING_RETENTION_DAYS",
                1,
                u64::from(qalaa_core::terminal::MAX_RETENTION_DAYS),
            )?
            .and_then(|d| u32::try_from(d).ok()),
            history_retention_days: history_retention(
                std::env::var_os("QALAA_HISTORY_RETENTION_DAYS")
                    .map(|v| v.to_string_lossy().into_owned())
                    .as_deref(),
            )?,
            cookie_secure: env_bool("QALAA_COOKIE_SECURE", true)?,
            trust_proxy: env_bool("QALAA_TRUST_PROXY", false)?,
            demo: env_bool("QALAA_DEMO", false)?,
            build_concurrency: parse_concurrency(
                std::env::var("QALAA_BUILD_CONCURRENCY").ok().as_deref(),
            ),
            ssh_key_path: std::env::var("QALAA_SSH_KEY_PATH")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map_or_else(
                    || PathBuf::from(qalaa_ssh::DEFAULT_PANEL_KEY),
                    PathBuf::from,
                ),
            ssh_key_passphrase_file: passphrase_file_from_env()?,
            scanner_image: scanner_from_env()?,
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
}

/// Answers a provider request by its address. `None` means unreachable.
pub type OidcFake = Arc<dyn Fn(&str) -> Option<Vec<u8>> + Send + Sync>;

#[derive(Clone)]
pub struct AppState {
    /// Stands in for the OIDC provider in tests. Set from code only: no environment variable
    /// or setting reaches it, so the address guard on real requests cannot be turned off.
    pub oidc_fake: Option<OidcFake>,
    pub pool: PgPool,
    pub vault: Arc<SecretBox>,
    /// Counts per account and client network, so one client cannot lock out another.
    pub account_limiter: Arc<FailureLimiter>,
    /// Counts per account over all networks: the bound on parallel guessing.
    pub account_ceiling: Arc<FailureLimiter>,
    pub ip_limiter: Arc<FailureLimiter>,
    pub cfg: Arc<Config>,
    pub proxy_locks: Arc<ProxyLocks>,
    pub alerts: Arc<Alerts>,
    /// Wakes the sender of queued alert notifications.
    pub alert_sender: Arc<tokio::sync::Notify>,
    /// Held while alert states are read and written, so a rule switched off or removed is
    /// not raised again by a check that read it before.
    pub alert_states: Arc<tokio::sync::Mutex<()>>,
    /// When the monitor last finished a reading (unix seconds); 0 where it does not run.
    pub monitor_seen: Arc<AtomicI64>,
    /// Failed webhook attempts per client address. A verified delivery gives its slot back.
    pub hook_limiter: Arc<FailureLimiter>,
    /// Failed API bearer attempts per client address. A verified token gives its slot back.
    pub api_limiter: Arc<FailureLimiter>,
    /// Requests per client address to the public status page.
    pub status_limiter: Arc<FailureLimiter>,
    /// Searches per signed-in user.
    pub search_limiter: Arc<FailureLimiter>,
    /// Invite emails per signed-in user.
    pub invite_mail_limiter: Arc<FailureLimiter>,
    /// Requests per client address in demo mode.
    pub demo_limiter: Arc<FailureLimiter>,
    /// Audit rows for refusals of the per-app limit, so probing cannot flood the log.
    pub scope_audit_limiter: Arc<FailureLimiter>,
    /// Background loops and jobs, so a stop of the panel can wait for them.
    pub tasks: Tasks,
    /// Builders with a "Detect now" running: one at a time each.
    previews: Arc<Mutex<HashSet<Uuid>>>,
    /// Wakes the build worker when a build is queued.
    pub build_wake: Arc<tokio::sync::Notify>,
    /// Wakes the backup worker when a backup, drill or audit export is requested.
    pub backup_wake: Arc<tokio::sync::Notify>,
    /// Wakes the job, cleanup and security worker when a run is requested.
    pub ops_wake: Arc<tokio::sync::Notify>,
    /// Terminal sessions that may be open at once.
    pub terminal_slots: Arc<tokio::sync::Semaphore>,
    /// Held while the panel SSH key is tested against the servers or switched, so two
    /// Owners cannot rotate it at the same moment.
    pub key_rotation: Arc<tokio::sync::Mutex<()>>,
}

/// More than this many open terminals at once is a script, not a person.
const TERMINAL_SESSIONS: usize = 4;

impl AppState {
    /// Alerts start off. `with_alerts` turns them on from the environment settings.
    pub fn new(pool: PgPool, vault: SecretBox, cfg: Config) -> Self {
        let window = Duration::from_secs(15 * 60);
        super::servers::set_passphrase_file(cfg.ssh_key_passphrase_file.as_deref());
        Self {
            oidc_fake: None,
            pool,
            vault: Arc::new(vault),
            account_limiter: Arc::new(FailureLimiter::new(5, window)),
            account_ceiling: Arc::new(FailureLimiter::new(50, window)),
            ip_limiter: Arc::new(FailureLimiter::new(20, window)),
            cfg: Arc::new(cfg),
            proxy_locks: Arc::new(ProxyLocks::default()),
            alert_sender: Arc::default(),
            alert_states: Arc::default(),
            monitor_seen: Arc::default(),
            alerts: Arc::new(Alerts::disabled()),
            hook_limiter: Arc::new(FailureLimiter::new(10, window)),
            api_limiter: Arc::new(FailureLimiter::new(20, window)),
            status_limiter: Arc::new(FailureLimiter::new(60, Duration::from_secs(60))),
            search_limiter: Arc::new(FailureLimiter::new(60, Duration::from_secs(60))),
            invite_mail_limiter: Arc::new(FailureLimiter::new(10, Duration::from_secs(3600))),
            demo_limiter: Arc::new(FailureLimiter::new(240, Duration::from_secs(60))),
            scope_audit_limiter: Arc::new(FailureLimiter::new(10, window)),
            tasks: Tasks::default(),
            previews: Arc::default(),
            build_wake: Arc::new(tokio::sync::Notify::new()),
            backup_wake: Arc::new(tokio::sync::Notify::new()),
            ops_wake: Arc::new(tokio::sync::Notify::new()),
            terminal_slots: Arc::new(tokio::sync::Semaphore::new(TERMINAL_SESSIONS)),
            key_rotation: Arc::new(tokio::sync::Mutex::new(())),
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

/// `QALAA_BUILD_CONCURRENCY`: a number is clamped to 1..=8, anything else gives 2.
fn parse_concurrency(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(2, |n| n.clamp(1, 8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrency_defaults_to_two_for_unset_or_unreadable() {
        for raw in [None, Some(""), Some("-1"), Some("abc"), Some("1.5")] {
            assert_eq!(parse_concurrency(raw), 2, "{raw:?}");
        }
    }

    #[test]
    fn concurrency_number_is_clamped_to_one_to_eight() {
        assert_eq!(parse_concurrency(Some("0")), 1);
        assert_eq!(parse_concurrency(Some("1")), 1);
        assert_eq!(parse_concurrency(Some("8")), 8);
        assert_eq!(parse_concurrency(Some("9")), 8);
        assert_eq!(parse_concurrency(Some(" 3 ")), 3);
    }

    #[test]
    fn the_scanner_image_must_be_pinned_by_digest() {
        let good = format!("ghcr.io/acme/scanner@sha256:{}", "a".repeat(64));
        assert_eq!(scanner_from("X", None), Ok(None));
        assert_eq!(scanner_from("X", Some("  ")), Ok(None));
        assert_eq!(scanner_from("X", Some(&good)), Ok(Some(good.clone())));
        for bad in [
            "ghcr.io/acme/scanner:latest",
            "ghcr.io/acme/scanner",
            "x@sha256:12",
        ] {
            let e = scanner_from("X", Some(bad)).unwrap_err();
            assert!(e.starts_with("X "), "{e}");
            assert!(!e.contains(bad), "{e}");
        }
    }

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
    fn the_passphrase_file_is_checked_at_start_and_never_named_in_errors() {
        assert_eq!(passphrase_file_from("X", None), Ok(None));
        assert_eq!(passphrase_file_from("X", Some("  ")), Ok(None));
        let dir = std::env::temp_dir().join(format!("qalaa-pass-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ok = dir.join("pass");
        std::fs::write(&ok, "secret-words\n").unwrap();
        let empty = dir.join("empty");
        std::fs::write(&empty, "\n").unwrap();
        let ok_text = ok.to_string_lossy().into_owned();
        assert_eq!(passphrase_file_from("X", Some(&ok_text)), Ok(Some(ok)));
        let missing = dir.join("missing").to_string_lossy().into_owned();
        for bad in [missing, empty.to_string_lossy().into_owned()] {
            let e = passphrase_file_from("X", Some(&bad)).unwrap_err();
            assert!(e.starts_with("X "), "{e}");
            assert!(!e.contains(&bad), "{e}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn session_limits_default_to_the_old_fixed_values() {
        let (idle, ..) = IDLE_MINUTES;
        let (hours, ..) = MAX_HOURS;
        let d = Config::default();
        assert_eq!(d.idle_timeout, Duration::from_secs(idle * 60));
        assert_eq!(d.absolute_timeout, Duration::from_secs(hours * 3600));
        assert_eq!(parse_bounded("X", None, idle, 5, 120), Ok(30));
        assert_eq!(parse_bounded("X", Some("  "), hours, 1, 24), Ok(12));
    }

    #[test]
    fn session_limit_bounds_are_enforced() {
        let idle = |t: &str| parse_bounded("QALAA_SESSION_IDLE_MINUTES", Some(t), 30, 5, 120);
        assert_eq!(idle("5"), Ok(5));
        assert_eq!(idle(" 120 "), Ok(120));
        for bad in [
            "4",
            "121",
            "0",
            "-1",
            "abc",
            "1.5",
            "30m",
            "99999999999999999999",
        ] {
            let e = idle(bad).unwrap_err();
            assert!(
                e.contains("QALAA_SESSION_IDLE_MINUTES") && e.contains("5 to 120"),
                "{bad}: {e}"
            );
        }
        assert!(!idle("secret-text").unwrap_err().contains("secret-text"));
        let hours = |t: &str| parse_bounded("QALAA_SESSION_MAX_HOURS", Some(t), 12, 1, 24);
        assert_eq!(hours("1"), Ok(1));
        assert_eq!(hours("24"), Ok(24));
        assert!(hours("0").is_err() && hours("25").is_err());
    }

    #[test]
    fn history_retention_has_a_default_an_off_switch_and_bounds() {
        assert_eq!(history_retention(None), Ok(Some(180)));
        assert_eq!(history_retention(Some("0")), Ok(None));
        assert_eq!(history_retention(Some("30")), Ok(Some(30)));
        for bad in ["29", "3651", "-1", "month"] {
            assert!(history_retention(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn recording_retention_is_off_by_default_and_bounded() {
        assert_eq!(Config::default().recording_retention_days, None);
        let max = u64::from(qalaa_core::terminal::MAX_RETENTION_DAYS);
        assert_eq!(parse_bounded("X", Some("1"), 1, 1, max), Ok(1));
        assert_eq!(parse_bounded("X", Some("3650"), 1, 1, max), Ok(max));
        assert!(parse_bounded("X", Some("0"), 1, 1, max).is_err());
        assert!(parse_bounded("X", Some("3651"), 1, 1, max).is_err());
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
