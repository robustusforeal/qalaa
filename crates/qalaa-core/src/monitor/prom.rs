//! The Prometheus text exposition format, written by hand. Pure: the handler passes in the
//! latest samples, the names the panel already shows, and a few counts.
//!
//! Labels carry names only: `server`, `app`, `container`, `mount`. Never an address, a URL,
//! an environment value or a message text. A sample whose server or app is unknown (deleted)
//! is dropped, and so is a sample that is not fresh.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use uuid::Uuid;

/// A sample older than this is left out, like the panel does for its own pages.
pub const FRESH_SECS: f64 = 180.0;

/// The newest value of one (target, metric) pair.
#[derive(Debug, Clone)]
pub struct LatestSample {
    pub target: String,
    pub metric: String,
    pub value: f64,
    pub age_secs: f64,
}

/// The names behind the ids in a target.
#[derive(Debug, Default)]
pub struct Names {
    pub servers: HashMap<Uuid, String>,
    /// App id to (app name, server id).
    pub apps: HashMap<Uuid, (String, Uuid)>,
}

/// Counts of the panel itself.
#[derive(Debug, Default)]
pub struct PanelCounts {
    /// Deployments on record by status.
    pub deployments: Vec<(String, i64)>,
    /// Alert deliveries by (channel, result).
    pub deliveries: Vec<(String, String, i64)>,
    /// Seconds since the last successful backup finished; `None` when there is none.
    pub backup_age_secs: Option<f64>,
    /// Seconds since the monitor last finished reading a server; `None` when it is not run.
    pub monitor_age_secs: Option<f64>,
}

/// The stored metrics that are exposed, each with its help text. The gauge is named
/// `qalaa_<metric>`.
const METRICS: [(&str, &str); 15] = [
    ("cpu_pct", "CPU use of a server, in percent."),
    ("mem_pct", "Memory use of a server, in percent."),
    ("disk_pct", "Disk use of a mount, in percent."),
    ("inode_pct", "Inode use of a mount, in percent."),
    ("load_per_core", "One-minute load average per CPU core."),
    ("container_cpu_pct", "CPU use of a container, in percent."),
    (
        "container_mem_pct",
        "Memory use of a container, in percent.",
    ),
    (
        "container_running",
        "1 when the container is running, else 0.",
    ),
    (
        "container_restart_count",
        "Restarts Docker counted for the container since it was created.",
    ),
    (
        "container_oom",
        "1 when the container was killed for lack of memory.",
    ),
    (
        "app_health_ok",
        "1 when the app's health check passes, else 0.",
    ),
    (
        "server_up",
        "1 when the panel could reach the server, else 0.",
    ),
    (
        "tls_days_left",
        "Days left on the soonest-expiring certificate of a server.",
    ),
    (
        "job_ok",
        "1 when the last runs of the app's jobs succeeded, else 0.",
    ),
    (
        "security_ok",
        "1 when the security checks of a server pass, else 0.",
    ),
];

/// Where a target points, as ids and names.
#[derive(Debug, PartialEq, Eq)]
struct Parsed {
    server: Option<Uuid>,
    app: Option<Uuid>,
    container: Option<String>,
    mount: Option<String>,
}

/// Reads the target text the monitor stores: `server:<id>`, `server:<id>/disk:<mount>`,
/// `server:<id>/tls:<host>`, `server:<id>/security:<check>`, `container:<id>/<name>`,
/// `app:<id>` and `app:<id>/job:<id>`. The host, check and job parts are dropped: they are
/// folded into the server or app, so no domain or job name reaches a label.
fn parse_target(target: &str) -> Option<Parsed> {
    let none = Parsed {
        server: None,
        app: None,
        container: None,
        mount: None,
    };
    if let Some(rest) = target.strip_prefix("server:") {
        let (id, tail) = rest
            .split_once('/')
            .map_or((rest, None), |(a, b)| (a, Some(b)));
        let server = Uuid::parse_str(id).ok()?;
        return match tail {
            None => Some(Parsed {
                server: Some(server),
                ..none
            }),
            Some(t) if t.starts_with("tls:") || t.starts_with("security:") => Some(Parsed {
                server: Some(server),
                ..none
            }),
            Some(t) => Some(Parsed {
                server: Some(server),
                mount: Some(t.strip_prefix("disk:")?.to_owned()),
                ..none
            }),
        };
    }
    if let Some(rest) = target.strip_prefix("container:") {
        let (id, name) = rest.split_once('/')?;
        return Some(Parsed {
            server: Some(Uuid::parse_str(id).ok()?),
            container: Some(name.to_owned()),
            ..none
        });
    }
    let rest = target.strip_prefix("app:")?;
    let (id, tail) = rest
        .split_once('/')
        .map_or((rest, None), |(a, b)| (a, Some(b)));
    if tail.is_some_and(|t| !t.starts_with("job:")) {
        return None;
    }
    Some(Parsed {
        app: Some(Uuid::parse_str(id).ok()?),
        ..none
    })
}

/// A label value, escaped as the format requires.
fn escape(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn label_set(pairs: &[(&str, &str)]) -> String {
    let body: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
        .collect();
    body.join(",")
}

/// A word that is safe as a label value without a check of its contents: lowercase letters,
/// digits, `_` and `-`, at most 32 characters.
fn plain_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// The label set of a sample, or `None` when the server or app is not known.
fn labels_of(p: &Parsed, names: &Names) -> Option<String> {
    let app = match p.app {
        Some(id) => Some(names.apps.get(&id)?),
        None => None,
    };
    let server_id = p.server.or(app.map(|(_, s)| *s))?;
    let server = names.servers.get(&server_id)?;
    let mut pairs = vec![("server", server.as_str())];
    if let Some((name, _)) = app {
        pairs.push(("app", name.as_str()));
    }
    if let Some(c) = &p.container {
        pairs.push(("container", c.as_str()));
    }
    if let Some(m) = &p.mount {
        pairs.push(("mount", m.as_str()));
    }
    Some(label_set(&pairs))
}

fn family(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// The whole page. Families are in a fixed order and series are sorted, so two scrapes of the
/// same data are identical.
pub fn render(latest: &[LatestSample], names: &Names, counts: &PanelCounts) -> String {
    // metric -> label set -> value. Several targets can fold into one series (the
    // certificates of a server, the jobs of an app): the lowest value, the worst, wins.
    let mut series: BTreeMap<&str, BTreeMap<String, f64>> = BTreeMap::new();
    for s in latest {
        if s.age_secs > FRESH_SECS || !s.value.is_finite() {
            continue;
        }
        let Some(&(metric, _)) = METRICS.iter().find(|(m, _)| *m == s.metric) else {
            continue;
        };
        let Some(labels) = parse_target(&s.target).and_then(|p| labels_of(&p, names)) else {
            continue;
        };
        series
            .entry(metric)
            .or_default()
            .entry(labels)
            .and_modify(|v| *v = v.min(s.value))
            .or_insert(s.value);
    }

    let mut out = String::new();
    for (metric, help) in METRICS {
        let Some(rows) = series.get(metric) else {
            continue;
        };
        let name = format!("qalaa_{metric}");
        family(&mut out, &name, "gauge", help);
        for (labels, value) in rows {
            let _ = writeln!(out, "{name}{{{labels}}} {value}");
        }
    }

    let mut deployments: Vec<&(String, i64)> = counts
        .deployments
        .iter()
        .filter(|(s, _)| plain_word(s))
        .collect();
    deployments.sort();
    if !deployments.is_empty() {
        family(
            &mut out,
            "qalaa_deployments",
            "gauge",
            "Deployments on record, by status.",
        );
        for (status, n) in deployments {
            let _ = writeln!(out, "qalaa_deployments{{status=\"{status}\"}} {n}");
        }
    }

    let mut deliveries: Vec<&(String, String, i64)> = counts
        .deliveries
        .iter()
        .filter(|(c, r, _)| plain_word(c) && plain_word(r))
        .collect();
    deliveries.sort();
    if !deliveries.is_empty() {
        family(
            &mut out,
            "qalaa_alert_deliveries",
            "gauge",
            "Alert deliveries on record (a resend or history cleanup can lower it), by channel and result.",
        );
        for (channel, result, n) in deliveries {
            let _ = writeln!(
                out,
                "qalaa_alert_deliveries{{channel=\"{channel}\",result=\"{result}\"}} {n}"
            );
        }
    }

    if let Some(age) = counts.backup_age_secs.filter(|a| a.is_finite()) {
        family(
            &mut out,
            "qalaa_last_successful_backup_age_seconds",
            "gauge",
            "Seconds since the last successful backup finished.",
        );
        let _ = writeln!(out, "qalaa_last_successful_backup_age_seconds {age}");
    }
    if let Some(age) = counts.monitor_age_secs.filter(|a| a.is_finite()) {
        family(
            &mut out,
            "qalaa_monitor_last_round_age_seconds",
            "gauge",
            "Seconds since the monitor last finished a reading.",
        );
        let _ = writeln!(out, "qalaa_monitor_last_round_age_seconds {age}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: Uuid = Uuid::from_u128(1);
    const APP: Uuid = Uuid::from_u128(2);

    fn names() -> Names {
        Names {
            servers: HashMap::from([(SERVER, "main".to_owned())]),
            apps: HashMap::from([(APP, ("web".to_owned(), SERVER))]),
        }
    }

    fn sample(target: String, metric: &str, value: f64) -> LatestSample {
        LatestSample {
            target,
            metric: metric.to_owned(),
            value,
            age_secs: 5.0,
        }
    }

    #[test]
    fn a_sample_appears_with_its_labels() {
        let latest = [
            sample(format!("server:{SERVER}"), "cpu_pct", 12.5),
            sample(
                format!("server:{SERVER}/disk:/var/lib data"),
                "disk_pct",
                80.0,
            ),
            sample(
                format!("container:{SERVER}/web-1"),
                "container_mem_pct",
                3.0,
            ),
            sample(format!("app:{APP}"), "app_health_ok", 1.0),
        ];
        let page = render(&latest, &names(), &PanelCounts::default());
        assert!(page.contains("# TYPE qalaa_cpu_pct gauge\n"));
        assert!(page.contains("qalaa_cpu_pct{server=\"main\"} 12.5\n"));
        assert!(page.contains("qalaa_disk_pct{server=\"main\",mount=\"/var/lib data\"} 80\n"));
        assert!(page.contains("qalaa_container_mem_pct{server=\"main\",container=\"web-1\"} 3\n"));
        assert!(page.contains("qalaa_app_health_ok{server=\"main\",app=\"web\"} 1\n"));
    }

    #[test]
    fn folded_targets_give_one_series_with_the_worst_value() {
        let latest = [
            sample(
                format!("server:{SERVER}/tls:a.example.com"),
                "tls_days_left",
                40.0,
            ),
            sample(
                format!("server:{SERVER}/tls:b.example.com"),
                "tls_days_left",
                9.0,
            ),
            sample(format!("server:{SERVER}/security:ssh"), "security_ok", 1.0),
            sample(format!("server:{SERVER}/security:ufw"), "security_ok", 0.0),
            sample(
                format!("app:{APP}/job:{}", Uuid::from_u128(7)),
                "job_ok",
                1.0,
            ),
        ];
        let page = render(&latest, &names(), &PanelCounts::default());
        assert!(page.contains("qalaa_tls_days_left{server=\"main\"} 9\n"));
        assert!(page.contains("qalaa_security_ok{server=\"main\"} 0\n"));
        assert!(page.contains("qalaa_job_ok{server=\"main\",app=\"web\"} 1\n"));
        // No domain, check name or job id is in the page.
        for word in ["example.com", "ssh", "ufw", "0000000007"] {
            assert!(!page.contains(word), "{word}");
        }
    }

    #[test]
    fn stale_unknown_and_unlisted_samples_are_left_out() {
        let mut stale = sample(format!("server:{SERVER}"), "cpu_pct", 1.0);
        stale.age_secs = FRESH_SECS + 1.0;
        let latest = [
            stale,
            sample(format!("server:{}", Uuid::from_u128(99)), "cpu_pct", 2.0),
            sample(format!("server:{SERVER}"), "load1", 3.0),
            sample(format!("server:{SERVER}"), "mem_pct", f64::NAN),
            sample("nonsense".to_owned(), "cpu_pct", 4.0),
        ];
        assert_eq!(render(&latest, &names(), &PanelCounts::default()), "");
    }

    #[test]
    fn label_values_are_escaped() {
        let mut n = names();
        n.servers.insert(SERVER, "a\"b\\c\nd".to_owned());
        let page = render(
            &[sample(format!("server:{SERVER}"), "cpu_pct", 1.0)],
            &n,
            &PanelCounts::default(),
        );
        assert!(page.contains(r#"qalaa_cpu_pct{server="a\"b\\c\nd"} 1"#));
        assert_eq!(page.lines().count(), 3);
    }

    #[test]
    fn panel_counts_are_written_and_odd_labels_are_dropped() {
        let counts = PanelCounts {
            deployments: vec![
                ("succeeded".into(), 7),
                ("failed".into(), 2),
                ("x\"y".into(), 1),
            ],
            deliveries: vec![
                ("email".into(), "ok".into(), 5),
                ("slack".into(), "failed".into(), 1),
                ("a b".into(), "ok".into(), 9),
            ],
            backup_age_secs: Some(3600.0),
            monitor_age_secs: Some(42.0),
        };
        let page = render(&[], &names(), &counts);
        assert!(page.contains("qalaa_deployments{status=\"failed\"} 2\n"));
        assert!(page.contains("qalaa_deployments{status=\"succeeded\"} 7\n"));
        assert!(page.contains("# TYPE qalaa_alert_deliveries gauge\n"));
        assert!(page.contains("qalaa_alert_deliveries{channel=\"email\",result=\"ok\"} 5\n"));
        assert!(page.contains("qalaa_last_successful_backup_age_seconds 3600\n"));
        assert!(page.contains("qalaa_monitor_last_round_age_seconds 42\n"));
        assert!(!page.contains("x\"y") && !page.contains("a b"));
        let none = render(&[], &names(), &PanelCounts::default());
        assert_eq!(none, "");
    }

    #[test]
    fn every_line_is_a_comment_or_a_sample() {
        let latest = [sample(format!("server:{SERVER}"), "cpu_pct", 0.1)];
        let counts = PanelCounts {
            deployments: vec![("succeeded".into(), 1)],
            deliveries: vec![("email".into(), "ok".into(), 1)],
            backup_age_secs: Some(1.5),
            monitor_age_secs: Some(1.0),
        };
        let page = render(&latest, &names(), &counts);
        assert!(page.ends_with('\n'));
        for line in page.lines() {
            assert!(
                line.starts_with("# HELP qalaa_")
                    || line.starts_with("# TYPE qalaa_")
                    || line.starts_with("qalaa_"),
                "{line}"
            );
        }
    }

    #[test]
    fn targets_are_parsed_by_shape() {
        let p = parse_target(&format!("server:{SERVER}/disk:/")).unwrap();
        assert_eq!(p.mount.as_deref(), Some("/"));
        assert!(parse_target(&format!("server:{SERVER}/weird:x")).is_none());
        assert!(parse_target(&format!("app:{APP}/other:x")).is_none());
        assert!(parse_target("server:not-a-uuid").is_none());
        assert!(parse_target("container:no-slash").is_none());
    }
}
