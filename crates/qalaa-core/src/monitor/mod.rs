//! Monitoring: what is measured, how the output of the one SSH command is read, when a
//! rule fires, and how long samples are kept. Everything here is pure except `store`.

#[cfg(feature = "db")]
pub mod channels;
#[cfg(feature = "db")]
pub mod mutes;
#[cfg(feature = "db")]
pub mod outbox;
pub mod parse;
pub mod prom;
pub mod rules;
#[cfg(feature = "db")]
pub mod store;
pub mod usage;
#[cfg(feature = "db")]
pub mod webhook;

use uuid::Uuid;

use crate::deploy::HealthTarget;

/// What a sample describes. It decides the `target` text stored with the sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entity {
    Server,
    Disk(String),
    Container(String),
    App(Uuid),
    Tls(String),
}

impl Entity {
    /// `server` is the server the command ran on.
    pub fn target(&self, server: Uuid) -> String {
        match self {
            Entity::Server => format!("server:{server}"),
            Entity::Disk(m) => format!("server:{server}/disk:{m}"),
            Entity::Container(n) => format!("container:{server}/{n}"),
            Entity::App(a) => format!("app:{a}"),
            Entity::Tls(h) => format!("server:{server}/tls:{h}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub entity: Entity,
    pub metric: &'static str,
    pub value: f64,
}

/// An app whose health is probed in the same SSH command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthProbe {
    pub app: Uuid,
    pub container: String,
    /// The HTTP request to make. None for an app with nothing to ask over HTTP (a managed
    /// database, or health checks switched off): it is healthy while its container runs.
    pub http: Option<HealthTarget>,
}

/// The metrics a rule may watch. The name is also the translation key suffix
/// (`metric.<name>`).
pub const RULE_METRICS: &[&str] = &[
    "cpu_pct",
    "mem_pct",
    "disk_pct",
    "inode_pct",
    "load_per_core",
    "container_cpu_pct",
    "container_mem_pct",
    "container_restarts_10m",
    "container_running",
    "container_oom",
    "app_health_ok",
    "server_up",
    "tls_days_left",
    "job_ok",
    "security_ok",
];

/// Raw samples are kept this long, then rolled into hours.
pub const RAW_KEEP_SECS: i64 = 48 * 3600;
/// Hourly rows are kept this long.
pub const HOURLY_KEEP_SECS: i64 = 30 * 86_400;
/// Alert history is kept this long.
pub const HISTORY_KEEP_SECS: i64 = 365 * 86_400;

pub fn hour_start(ts: i64) -> i64 {
    ts - ts.rem_euclid(3600)
}

/// What retention does at `now` (unix seconds). Both cut-offs sit on a whole hour, so an
/// hour is rolled up once, complete, and never in two halves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cutoffs {
    /// Raw rows before this are rolled into hourly rows and deleted.
    pub raw_before: i64,
    /// Hourly rows before this are deleted.
    pub hourly_before: i64,
    /// History rows before this are deleted.
    pub history_before: i64,
}

pub fn cutoffs(now: i64) -> Cutoffs {
    Cutoffs {
        raw_before: hour_start(now - RAW_KEEP_SECS),
        hourly_before: hour_start(now - HOURLY_KEEP_SECS),
        history_before: now - HISTORY_KEEP_SECS,
    }
}

/// Days left on every valid certificate named in the proxy's `status.json`, from the
/// certificate's own expiry date. A status file without `expires_at` gives no sample.
pub fn proxy_tls_samples(status_json: &str, now: i64) -> Vec<(String, f64)> {
    use crate::proxy::config::{CertState, ProxyStatus};
    let Some(status) = ProxyStatus::parse(status_json) else {
        return Vec::new();
    };
    status
        .certs
        .into_iter()
        .filter(|c| c.state == CertState::Valid && c.host.len() <= 253)
        .filter_map(|c| {
            let left = i64::try_from(c.expires_at?).ok()? - now;
            Some((c.host, left as f64 / 86_400.0))
        })
        .collect()
}

/// How many times a container restarted inside the window: its count now minus the
/// lowest count seen in the window. A counter that went down (the container was
/// recreated) counts as no restarts.
pub fn restart_delta(now_count: f64, lowest_in_window: Option<f64>) -> f64 {
    lowest_in_window.map_or(0.0, |low| (now_count - low).max(0.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_stable_and_distinct() {
        let s = Uuid::nil();
        let a = Uuid::from_u128(7);
        let all = [
            Entity::Server.target(s),
            Entity::Disk("/".into()).target(s),
            Entity::Container("web".into()).target(s),
            Entity::App(a).target(s),
            Entity::Tls("a.example.com".into()).target(s),
        ];
        let set: std::collections::BTreeSet<_> = all.iter().collect();
        assert_eq!(set.len(), all.len());
        assert_eq!(all[1], format!("server:{s}/disk:/"));
        assert_eq!(all[3], format!("app:{a}"));
    }

    #[test]
    fn retention_cut_offs_sit_on_whole_hours() {
        let now = 1_800_000_123;
        let c = cutoffs(now);
        assert_eq!(c.raw_before % 3600, 0);
        assert_eq!(c.hourly_before % 3600, 0);
        assert!(c.raw_before <= now - RAW_KEEP_SECS);
        assert!(now - RAW_KEEP_SECS - c.raw_before < 3600);
        assert!(c.hourly_before < c.raw_before);
        assert_eq!(c.history_before, now - HISTORY_KEEP_SECS);
        // Exactly on an hour: nothing moves.
        let on_hour = 3600 * 500_000;
        assert_eq!(cutoffs(on_hour).raw_before, on_hour - RAW_KEEP_SECS);
    }

    #[test]
    fn hour_start_floors_also_before_the_epoch() {
        assert_eq!(hour_start(7199), 3600);
        assert_eq!(hour_start(3600), 3600);
        assert_eq!(hour_start(-1), -3600);
    }

    #[test]
    fn restart_delta_ignores_a_recreated_container() {
        assert!((restart_delta(9.0, Some(4.0)) - 5.0).abs() < f64::EPSILON);
        assert!(restart_delta(0.0, Some(30.0)).abs() < f64::EPSILON);
        assert!(restart_delta(5.0, None).abs() < f64::EPSILON);
    }

    #[test]
    fn every_rule_metric_is_translated() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for m in RULE_METRICS {
            let k = format!("metric.{m}");
            assert!(ar.contains_key(&k) && en.contains_key(&k), "{k}");
        }
    }
}
