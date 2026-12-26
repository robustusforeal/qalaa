//! Shared application state: the database, the vault and what the running panel holds in
//! memory. Nothing here is a process-wide global, so two states never share anything.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use qalaa_core::appearance::Appearance;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::auth::ratelimit::FailureLimiter;
use sqlx::PgPool;
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

use crate::web::auth::oidc_http::{Network, ProviderHttp};
use crate::web::config::Config;
use crate::web::monitoring::alerts::Alerts;
use crate::web::settings::update::Releases;
use crate::web::tasks::Tasks;

/// The failure and request counters. Each bounds one thing.
#[derive(Clone)]
pub struct Limiters {
    /// Counts per account and client network, so one client cannot lock out another.
    pub account: Arc<FailureLimiter>,
    /// Counts per account over all networks: the bound on parallel guessing.
    pub account_ceiling: Arc<FailureLimiter>,
    pub ip: Arc<FailureLimiter>,
    /// Failed webhook attempts per client address. A verified delivery gives its slot back.
    pub hook: Arc<FailureLimiter>,
    /// Failed API bearer attempts per client address. A verified token gives its slot back.
    pub api: Arc<FailureLimiter>,
    /// Requests per client address to the public status page.
    pub status: Arc<FailureLimiter>,
    /// Searches per signed-in user.
    pub search: Arc<FailureLimiter>,
    /// Invite emails per signed-in user.
    pub invite_mail: Arc<FailureLimiter>,
    /// Requests per client address in demo mode.
    pub demo: Arc<FailureLimiter>,
    /// Audit rows for refusals of the per-app limit, so probing cannot flood the log.
    pub scope_audit: Arc<FailureLimiter>,
}

impl Default for Limiters {
    fn default() -> Self {
        let of = |max, secs| Arc::new(FailureLimiter::new(max, Duration::from_secs(secs)));
        let (minute, window, hour) = (60, 15 * 60, 3600);
        Self {
            account: of(5, window),
            account_ceiling: of(50, window),
            ip: of(20, window),
            hook: of(10, window),
            api: of(20, window),
            status: of(60, minute),
            search: of(60, minute),
            invite_mail: of(10, hour),
            demo: of(240, minute),
            scope_audit: of(10, window),
        }
    }
}

/// How a request tells a background worker that there is something to do.
#[derive(Clone, Default)]
pub struct Wakes {
    /// A build is queued.
    pub build: Arc<Notify>,
    /// A backup, drill or audit export is requested.
    pub backup: Arc<Notify>,
    /// A job, cleanup or security run is requested.
    pub ops: Arc<Notify>,
    /// Alert notifications are queued.
    pub alerts: Arc<Notify>,
}

/// Ids that have something running on them, one claim each.
#[derive(Clone, Default)]
pub struct Claims(Arc<Mutex<HashSet<Uuid>>>);

impl Claims {
    /// `None` while the id is already claimed.
    pub fn take(&self, id: Uuid) -> Option<Claim> {
        let free = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id);
        // Not `then_some`: a guard built for a refused claim would free the running one.
        free.then(|| Claim {
            set: self.clone(),
            id,
        })
    }
}

/// Holds one claim; dropping it frees the id.
pub struct Claim {
    set: Claims,
    id: Uuid,
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.set
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

/// Deployments (or, while an approval is pending, approval requests) whose Owner asked to
/// deploy past a refused scan, with that Owner. Held until the run takes it, and used up by
/// it. Lost on a restart, which then refuses (fails closed).
#[derive(Clone, Default)]
pub struct ScanOverrides(Arc<Mutex<BTreeMap<Uuid, Uuid>>>);

impl ScanOverrides {
    pub fn arm(&self, key: Uuid, owner: Uuid) {
        if let Ok(mut map) = self.0.lock() {
            map.insert(key, owner);
        }
    }

    /// The Owner who authorized the override, once.
    pub fn take(&self, key: Uuid) -> Option<Uuid> {
        self.0.lock().ok().and_then(|mut map| map.remove(&key))
    }

    /// An approval was granted: the override its Owner asked for moves to the deployment it
    /// started.
    pub fn carry(&self, approval: Uuid, dep: Uuid) {
        if let Some(owner) = self.take(approval) {
            self.arm(dep, owner);
        }
    }
}

/// The saved look of the panel, as every page is drawn with it.
#[derive(Clone, Default)]
pub struct SavedLook(Arc<RwLock<Appearance>>);

impl SavedLook {
    pub fn get(&self) -> Appearance {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set(&self, a: Appearance) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = a;
    }
}

/// One lock per server: proxy config changes for a server run one at a time, so two
/// changes never build their config from the same stale state. Qalaa runs as a single
/// instance, so an in-process lock is enough.
#[derive(Default)]
pub struct ProxyLocks(Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>);

impl ProxyLocks {
    pub async fn lock(&self, server: Uuid) -> tokio::sync::OwnedMutexGuard<()> {
        let m = {
            let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            map.entry(server).or_default().clone()
        };
        m.lock_owned().await
    }
}

#[derive(Clone)]
pub struct AppState {
    /// How the OIDC provider is reached. Replaced from code only (tests): no environment
    /// variable or setting reaches it, so the address guard cannot be turned off.
    pub provider: Arc<dyn ProviderHttp>,
    pub pool: PgPool,
    pub vault: Arc<SecretBox>,
    pub cfg: Arc<Config>,
    pub limits: Limiters,
    pub wake: Wakes,
    pub proxy_locks: Arc<ProxyLocks>,
    pub alerts: Arc<Alerts>,
    /// Held while alert states are read and written, so a rule switched off or removed is
    /// not raised again by a check that read it before.
    pub alert_states: Arc<tokio::sync::Mutex<()>>,
    /// When the monitor last finished a reading (unix seconds); 0 where it does not run.
    pub monitor_seen: Arc<AtomicI64>,
    /// Background loops and jobs, so a stop of the panel can wait for them.
    pub tasks: Tasks,
    /// Builders with a "Detect now" running: one at a time each.
    pub detecting: Claims,
    /// Servers with a security check running: one at a time each.
    pub checking: Claims,
    pub scan_overrides: ScanOverrides,
    pub look: SavedLook,
    /// The last release list, for the update page.
    pub releases: Arc<Releases>,
    /// Terminal sessions that may be open at once.
    pub terminal_slots: Arc<Semaphore>,
    /// Live log follows that may run at once.
    pub follow_slots: Arc<Semaphore>,
    /// Log searches that may run at once.
    pub log_search_slots: Arc<Semaphore>,
    /// Held while the panel SSH key is tested against the servers or switched, so two
    /// Owners cannot rotate it at the same moment.
    pub key_rotation: Arc<tokio::sync::Mutex<()>>,
}

/// More than this many open terminals at once is a script, not a person.
const TERMINAL_SESSIONS: usize = 4;

impl AppState {
    /// Alerts start off. `with_alerts` turns them on from the environment settings.
    pub fn new(pool: PgPool, vault: SecretBox, cfg: Config) -> Self {
        let slots = |n| Arc::new(Semaphore::new(n));
        Self {
            provider: Arc::new(Network),
            pool,
            vault: Arc::new(vault),
            cfg: Arc::new(cfg),
            limits: Limiters::default(),
            wake: Wakes::default(),
            proxy_locks: Arc::default(),
            alerts: Arc::new(Alerts::disabled()),
            alert_states: Arc::default(),
            monitor_seen: Arc::default(),
            tasks: Tasks::default(),
            detecting: Claims::default(),
            checking: Claims::default(),
            scan_overrides: ScanOverrides::default(),
            look: SavedLook::default(),
            releases: Arc::default(),
            terminal_slots: slots(TERMINAL_SESSIONS),
            follow_slots: slots(crate::web::apps::logs::MAX_FOLLOWS),
            log_search_slots: slots(crate::web::apps::logs_search::MAX_SEARCHES),
            key_rotation: Arc::default(),
        }
    }

    #[must_use]
    pub fn with_alerts(self, alerts: Alerts) -> Self {
        Self {
            alerts: Arc::new(alerts),
            ..self
        }
    }

    /// Reads the saved appearance. Call once at start, after migrations.
    pub async fn load_appearance(&self) -> Result<(), sqlx::Error> {
        self.look
            .set(qalaa_core::appearance::load(&self.pool).await?);
        Ok(())
    }

    /// Seconds since the monitor last finished a reading; `None` where it does not run.
    pub fn monitor_age(&self, now: i64) -> Option<i64> {
        Some(self.monitor_seen.load(Ordering::Relaxed))
            .filter(|seen| *seen > 0)
            .map(|seen| (now - seen).max(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(cfg: Config) -> AppState {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let key = [Uuid::new_v4(), Uuid::new_v4()].map(|u| u.into_bytes());
        let vault = SecretBox::from_key_bytes(key.as_flattened()).unwrap();
        AppState::new(pool, vault, cfg)
    }

    #[tokio::test]
    async fn two_states_share_nothing() {
        let file = std::path::PathBuf::from("/run/secrets/one");
        let a = state(Config {
            ssh_key_passphrase_file: Some(file.clone()),
            ..Config::default()
        });
        let b = state(Config::default());
        assert_eq!(a.key_files("k".into()).passphrase_file, Some(file));
        assert_eq!(b.key_files("k".into()).passphrase_file, None);

        let id = Uuid::new_v4();
        let held = a.checking.take(id);
        assert!(held.is_some() && a.checking.take(id).is_none() && b.checking.take(id).is_some());
        drop(held);
        assert!(a.checking.take(id).is_some());

        a.scan_overrides.arm(id, id);
        assert_eq!(b.scan_overrides.take(id), None);
        assert_eq!(a.scan_overrides.take(id), Some(id));
        assert_eq!(a.scan_overrides.take(id), None, "single use");

        // An override asked with an approval moves to the deployment it starts.
        let (approval, dep) = (Uuid::new_v4(), Uuid::new_v4());
        a.scan_overrides.arm(approval, id);
        a.scan_overrides.carry(approval, dep);
        assert_eq!(a.scan_overrides.take(approval), None);
        assert_eq!(a.scan_overrides.take(dep), Some(id));
    }
}
