//! The numbers on the home cards and the items of the "Needs attention" box, built from
//! facts the panel already stores. Pure: `home_store` gathers the facts, the web layer
//! draws the result, and nothing here touches a database or a server.

use std::collections::HashMap;

use uuid::Uuid;

use crate::home::Attention;
use crate::i18n::Locale;
use crate::monitor::hour_start;

/// A certificate is listed when it has fewer days left than this. It matches the
/// threshold of the built-in certificate rule.
pub const CERT_WARN_DAYS: f64 = 14.0;

#[derive(Debug, Clone, PartialEq)]
pub struct ServerFact {
    pub id: Uuid,
    pub name: String,
    /// The newest stored `server_up` sample, `None` when there is none.
    pub up: Option<bool>,
    /// Unix time of the newest sample that said the server was up, 0 when never.
    pub last_up: i64,
    /// The newest stored `cpu_pct` sample.
    pub cpu: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AppFact {
    pub id: Uuid,
    pub name: String,
    /// The newest stored health probe result, `None` when the app is not probed.
    pub ok: Option<bool>,
    /// The newest finished deployment, when it failed or is an automatic rollback.
    pub failed_deploy: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TargetFact {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub next_run_at: i64,
    /// Unix time of the newest successful backup, or of the target's creation when it
    /// never had one.
    pub ok_since: i64,
    /// Set when the newest finished backup of the target failed: the id of that backup.
    pub failed_backup: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CertFact {
    pub host: String,
    pub days_left: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FiringFact {
    pub rule: Uuid,
    pub metric: String,
    pub target: String,
    /// Unix time the breach began.
    pub since: i64,
}

/// Everything the home page reads. All of it comes from stored rows.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Facts {
    pub now: i64,
    pub servers: Vec<ServerFact>,
    pub apps: Vec<AppFact>,
    pub targets: Vec<TargetFact>,
    pub certs: Vec<CertFact>,
    pub firing: Vec<FiringFact>,
    pub users: usize,
    /// Enabled monitor rules and how many of them are not firing.
    pub monitors: usize,
    pub monitors_up: usize,
    /// Share of `server_up` samples that said up over 30 days, 0 to 100.
    pub uptime_pct: Option<f64>,
}

/// The four stat cards. `None` means there is no stored data: the page says so instead
/// of drawing a zero that was never measured.
#[derive(Debug, Clone, PartialEq)]
pub struct Cards {
    pub servers_total: usize,
    pub servers_online: Option<usize>,
    pub servers_down: usize,
    pub apps_total: usize,
    pub apps_running: Option<usize>,
    pub apps_down: usize,
    pub uptime_pct: Option<f64>,
    pub monitors: usize,
    pub monitors_up: usize,
    pub cpu_pct: Option<f64>,
}

pub fn cards(f: &Facts) -> Cards {
    let sampled = f.servers.iter().filter(|s| s.up.is_some()).count();
    let probed = f.apps.iter().filter(|a| a.ok.is_some()).count();
    let cpus: Vec<f64> = f.servers.iter().filter_map(|s| s.cpu).collect();
    Cards {
        servers_total: f.servers.len(),
        servers_online: (sampled > 0 || f.servers.is_empty())
            .then(|| f.servers.iter().filter(|s| s.up == Some(true)).count()),
        servers_down: f.servers.iter().filter(|s| s.up == Some(false)).count(),
        apps_total: f.apps.len(),
        apps_running: (probed > 0 || f.apps.is_empty())
            .then(|| f.apps.iter().filter(|a| a.ok == Some(true)).count()),
        apps_down: f.apps.iter().filter(|a| a.ok == Some(false)).count(),
        uptime_pct: f.uptime_pct,
        monitors: f.monitors,
        monitors_up: f.monitors_up,
        cpu_pct: mean(&cpus),
    }
}

/// The average, `None` for an empty list.
pub fn mean(v: &[f64]) -> Option<f64> {
    (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64)
}

/// One thing that needs a look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub kind: Attention,
    /// What it is about: a server, an app, a host. Empty for the setup gaps.
    pub subject: String,
    /// The metric name for a failing monitor, empty otherwise.
    pub metric: String,
    id: String,
    /// The state of the problem. A dismissal only hides the item while this stays the same.
    pub fingerprint: String,
}

impl Problem {
    fn new(kind: Attention, subject: &str, id: &str, fingerprint: String) -> Self {
        Problem {
            kind,
            subject: subject.to_owned(),
            metric: String::new(),
            id: id.to_owned(),
            fingerprint,
        }
    }

    /// Where the fix is.
    pub fn href(&self) -> String {
        match self.kind {
            Attention::DeployFailed => format!("/apps/{}", self.id),
            kind => kind.href().to_owned(),
        }
    }

    /// Identifies the item across page views. A dismissal is stored under it.
    pub fn key(&self) -> String {
        format!("{}:{}", self.kind.code(), self.id)
    }
}

/// The translation key of a metric name.
pub fn metric_key(metric: &str) -> String {
    format!("metric.{metric}")
}

/// Readable name for the target of a sample: the server or app it belongs to.
pub fn target_label(target: &str, f: &Facts) -> String {
    let id_of = |rest: &str| -> Option<Uuid> { rest.split('/').next()?.parse().ok() };
    let server = |id: Uuid| {
        f.servers
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.name.clone())
    };
    let named = if let Some(rest) = target.strip_prefix("server:") {
        let extra = rest.split_once('/').map(|(_, e)| e).unwrap_or("");
        id_of(rest).and_then(server).map(|n| {
            if extra.is_empty() {
                n
            } else {
                format!("{n} {extra}")
            }
        })
    } else if let Some(rest) = target.strip_prefix("app:") {
        id_of(rest).and_then(|id| f.apps.iter().find(|a| a.id == id).map(|a| a.name.clone()))
    } else if let Some(rest) = target.strip_prefix("container:") {
        let name = rest.split_once('/').map(|(_, n)| n).unwrap_or("");
        id_of(rest).and_then(server).map(|n| format!("{n} {name}"))
    } else {
        None
    };
    named.unwrap_or_else(|| target.to_owned())
}

/// A backup with no success for this long is stale even when the schedule looks fine.
pub const BACKUP_MAX_AGE_SECS: i64 = 48 * 3600;

/// A backup target is stale when it is switched on and either its next run is in the
/// past (the scheduler missed it) or it has had no successful backup for 48 hours. A
/// disabled target never counts: nothing was due.
pub fn is_stale(enabled: bool, next_run_at: i64, ok_since: i64, now: i64) -> bool {
    enabled && (next_run_at < now || now - ok_since > BACKUP_MAX_AGE_SECS)
}

/// The days a certificate has left become the day it ends, so the fingerprint stays the
/// same while it counts down and changes when the certificate is renewed.
fn cert_end_day(days_left: f64, now: i64) -> i64 {
    ((now as f64 + days_left * 86_400.0) / 86_400.0).floor() as i64
}

/// Every open problem, worst first. Setup gaps come last.
pub fn problems(f: &Facts) -> Vec<Problem> {
    let mut out = Vec::new();
    for s in f.servers.iter().filter(|s| s.up == Some(false)) {
        // The outage began after the last sample that said up. A whole hour, so the
        // number does not move when old samples are rolled into hours.
        let began = hour_start(s.last_up);
        out.push(Problem::new(
            Attention::ServerDown,
            &s.name,
            &s.id.to_string(),
            began.to_string(),
        ));
    }
    for a in &f.apps {
        if let Some(d) = a.failed_deploy {
            out.push(Problem::new(
                Attention::DeployFailed,
                &a.name,
                &a.id.to_string(),
                d.to_string(),
            ));
        }
    }
    for t in &f.targets {
        if let Some(b) = t.failed_backup {
            out.push(Problem::new(
                Attention::BackupFailed,
                &t.name,
                &t.id.to_string(),
                b.to_string(),
            ));
        } else if is_stale(t.enabled, t.next_run_at, t.ok_since, f.now) {
            out.push(Problem::new(
                Attention::BackupStale,
                &t.name,
                &t.id.to_string(),
                t.next_run_at.to_string(),
            ));
        }
    }
    for m in &f.firing {
        let mut p = Problem::new(
            Attention::MonitorFailing,
            &target_label(&m.target, f),
            &format!("{}:{}", m.rule, m.target),
            m.since.to_string(),
        );
        p.metric = m.metric.clone();
        out.push(p);
    }
    for c in f.certs.iter().filter(|c| c.days_left < CERT_WARN_DAYS) {
        out.push(Problem::new(
            Attention::CertExpiring,
            &c.host,
            &c.host,
            cert_end_day(c.days_left, f.now).to_string(),
        ));
    }
    let setup = crate::home::HomeSummary {
        servers: f.servers.len(),
        apps: f.apps.len(),
        backup_targets: f.targets.len(),
        users: f.users,
    };
    for a in crate::home::attention(&setup) {
        out.push(Problem::new(a, "", "setup", "1".to_owned()));
    }
    out.sort_by(|a, b| (a.kind, &a.subject).cmp(&(b.kind, &b.subject)));
    out
}

/// The problems this user has not dismissed in their current state. `dismissed` maps an
/// item key to the fingerprint it was dismissed with.
pub fn visible(all: Vec<Problem>, dismissed: &HashMap<String, String>) -> Vec<Problem> {
    all.into_iter()
        .filter(|p| dismissed.get(&p.key()) != Some(&p.fingerprint))
        .collect()
}

/// Which text says how many things need a look, and whether the number goes in front.
pub fn summary_key(locale: Locale, n: usize) -> (&'static str, bool) {
    if n == 0 {
        return ("home.sum.ok", false);
    }
    match locale.plural_form(n as u64) {
        "one" => ("home.sum.one", false),
        "two" => ("home.sum.two", false),
        "few" => ("home.sum.few", true),
        _ => ("home.sum.many", true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn server(n: u128, up: Option<bool>, cpu: Option<f64>) -> ServerFact {
        ServerFact {
            id: id(n),
            name: format!("srv{n}"),
            up,
            last_up: 7_300,
            cpu,
        }
    }

    fn healthy() -> Facts {
        Facts {
            now: 1_000_000,
            servers: vec![server(1, Some(true), Some(20.0))],
            apps: vec![AppFact {
                id: id(10),
                name: "web".into(),
                ok: Some(true),
                failed_deploy: None,
            }],
            targets: vec![TargetFact {
                id: id(20),
                name: "web db".into(),
                enabled: true,
                next_run_at: 2_000_000,
                ok_since: 1_000_000,
                failed_backup: None,
            }],
            users: 2,
            ..Facts::default()
        }
    }

    #[test]
    fn cards_count_online_and_running() {
        let mut f = healthy();
        f.servers.push(server(2, Some(false), Some(40.0)));
        f.servers.push(server(3, None, None));
        let c = cards(&f);
        assert_eq!(
            (c.servers_online, c.servers_total, c.servers_down),
            (Some(1), 3, 1)
        );
        assert_eq!((c.apps_running, c.apps_total), (Some(1), 1));
        assert_eq!(c.cpu_pct, Some(30.0));
    }

    #[test]
    fn no_samples_means_no_data_not_zero() {
        let f = Facts {
            servers: vec![server(1, None, None)],
            apps: vec![AppFact {
                id: id(10),
                name: "web".into(),
                ok: None,
                failed_deploy: None,
            }],
            ..Facts::default()
        };
        let c = cards(&f);
        assert_eq!(c.servers_online, None);
        assert_eq!(c.apps_running, None);
        assert_eq!(c.cpu_pct, None);
        assert_eq!(c.uptime_pct, None);
    }

    #[test]
    fn a_panel_without_servers_has_zero_of_zero() {
        let c = cards(&Facts::default());
        assert_eq!((c.servers_online, c.servers_total), (Some(0), 0));
    }

    #[test]
    fn mean_of_nothing_is_none() {
        assert_eq!(mean(&[]), None);
        assert_eq!(mean(&[10.0, 30.0]), Some(20.0));
    }

    #[test]
    fn a_healthy_panel_has_no_problems() {
        assert!(problems(&healthy()).is_empty());
    }

    #[test]
    fn problems_come_worst_first() {
        let mut f = healthy();
        f.servers[0].up = Some(false);
        f.targets[0].next_run_at = 5;
        f.certs.push(CertFact {
            host: "a.example".into(),
            days_left: 3.0,
        });
        f.firing.push(FiringFact {
            rule: id(30),
            metric: "cpu_pct".into(),
            target: format!("server:{}", id(1)),
            since: 99,
        });
        let kinds: Vec<Attention> = problems(&f).iter().map(|p| p.kind).collect();
        assert_eq!(
            kinds,
            vec![
                Attention::ServerDown,
                Attention::MonitorFailing,
                Attention::CertExpiring,
                Attention::BackupStale
            ]
        );
    }

    #[test]
    fn a_failed_backup_hides_the_stale_note_for_the_same_target() {
        let mut f = healthy();
        f.targets[0].next_run_at = 5;
        f.targets[0].failed_backup = Some(id(99));
        let kinds: Vec<Attention> = problems(&f).iter().map(|p| p.kind).collect();
        assert_eq!(kinds, vec![Attention::BackupFailed]);
    }

    #[test]
    fn a_disabled_target_is_never_stale() {
        assert!(is_stale(true, 100, 101, 101));
        assert!(!is_stale(true, 100, 100, 100));
        assert!(!is_stale(false, 1, 1, 1000));
    }

    #[test]
    fn no_success_for_48_hours_is_stale_even_when_on_schedule() {
        let day = 86_400;
        // Next run is in the future, last success 49 hours ago.
        assert!(is_stale(true, 10 * day, 7 * day - 3600, 9 * day));
        assert!(!is_stale(true, 10 * day, 7 * day + 3600, 9 * day));
        // Exactly 48 hours is still fine.
        assert!(!is_stale(true, 10 * day, 7 * day, 9 * day));
        assert!(!is_stale(false, 10 * day, 0, 9 * day));
    }

    #[test]
    fn a_far_certificate_is_not_listed() {
        let mut f = healthy();
        f.certs.push(CertFact {
            host: "ok.example".into(),
            days_left: 60.0,
        });
        assert!(problems(&f).is_empty());
    }

    #[test]
    fn the_certificate_fingerprint_holds_while_it_counts_down() {
        let now = 10 * 86_400;
        let a = cert_end_day(5.0, now);
        let b = cert_end_day(4.0, now + 86_400);
        assert_eq!(a, b);
        assert_ne!(a, cert_end_day(80.0, now));
    }

    #[test]
    fn a_failed_deploy_is_listed_with_a_link_and_dismissed_per_failure() {
        let mut f = healthy();
        f.apps[0].failed_deploy = Some(id(40));
        let first = problems(&f);
        assert_eq!(first[0].kind, Attention::DeployFailed);
        assert_eq!(first[0].href(), format!("/apps/{}", id(10)));
        let mut dismissed = HashMap::new();
        dismissed.insert(first[0].key(), first[0].fingerprint.clone());
        assert!(visible(problems(&f), &dismissed).is_empty());
        f.apps[0].failed_deploy = Some(id(41));
        assert_eq!(visible(problems(&f), &dismissed).len(), 1);
    }

    #[test]
    fn setup_gaps_are_problems_too_and_come_last() {
        let f = Facts {
            now: 10,
            servers: vec![server(1, Some(false), None)],
            users: 1,
            ..Facts::default()
        };
        let kinds: Vec<Attention> = problems(&f).iter().map(|p| p.kind).collect();
        assert_eq!(kinds, vec![Attention::ServerDown, Attention::NoApps]);
    }

    #[test]
    fn a_dismissed_item_is_hidden_until_its_state_changes() {
        let mut f = healthy();
        f.targets[0].failed_backup = Some(id(7));
        let first = problems(&f);
        let mut dismissed = HashMap::new();
        dismissed.insert(first[0].key(), first[0].fingerprint.clone());
        assert!(visible(problems(&f), &dismissed).is_empty());
        // A second failure is a new backup row: the item is back.
        f.targets[0].failed_backup = Some(id(8));
        assert_eq!(visible(problems(&f), &dismissed).len(), 1);
    }

    #[test]
    fn a_dismissal_of_another_item_does_not_hide_this_one() {
        let mut f = healthy();
        f.servers[0].up = Some(false);
        let mut dismissed = HashMap::new();
        dismissed.insert("server_down:other".to_owned(), "x".to_owned());
        assert_eq!(visible(problems(&f), &dismissed).len(), 1);
    }

    #[test]
    fn a_new_outage_of_the_same_server_comes_back() {
        let mut f = healthy();
        f.servers[0].up = Some(false);
        let first = problems(&f);
        let mut dismissed = HashMap::new();
        dismissed.insert(first[0].key(), first[0].fingerprint.clone());
        // The server recovered, was up at a later hour, and went down again.
        f.servers[0].last_up += 7_200;
        assert_eq!(visible(problems(&f), &dismissed).len(), 1);
    }

    #[test]
    fn the_outage_fingerprint_is_stable_inside_an_hour() {
        let mut f = healthy();
        f.servers[0].up = Some(false);
        let a = problems(&f)[0].fingerprint.clone();
        f.servers[0].last_up += 5;
        assert_eq!(a, problems(&f)[0].fingerprint);
    }

    #[test]
    fn a_monitor_item_names_the_server_it_watches() {
        let mut f = healthy();
        f.firing.push(FiringFact {
            rule: id(30),
            metric: "disk_pct".into(),
            target: format!("server:{}/disk:/", id(1)),
            since: 5,
        });
        let p = &problems(&f)[0];
        assert_eq!(p.subject, "srv1 disk:/");
        assert_eq!(p.metric, "disk_pct");
        assert_eq!(target_label("nonsense", &f), "nonsense");
    }

    #[test]
    fn the_summary_line_picks_the_right_text() {
        assert_eq!(summary_key(Locale::En, 0), ("home.sum.ok", false));
        assert_eq!(summary_key(Locale::En, 1), ("home.sum.one", false));
        assert_eq!(summary_key(Locale::En, 2), ("home.sum.two", false));
        assert_eq!(summary_key(Locale::En, 5), ("home.sum.few", true));
        assert_eq!(summary_key(Locale::En, 11), ("home.sum.many", true));
    }

    #[test]
    fn the_summary_keys_exist_in_both_locales() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let ar = parse(AR_JSON).expect("ar.json parses");
        let en = parse(EN_JSON).expect("en.json parses");
        for n in [0, 1, 2, 5, 11] {
            let (k, _) = summary_key(Locale::En, n);
            assert!(en.contains_key(k) && ar.contains_key(k), "{k}");
        }
    }
}
