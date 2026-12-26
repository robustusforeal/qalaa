//! The metrics command and the list of running containers. One SSH connection and one
//! script per server and round; the text it prints is read by `qalaa_core::monitor::parse`.
//! Nothing user-supplied reaches the script except container names and health paths of
//! apps, and those go through the same validation and quoting as a deploy.

use std::time::Duration;

use qalaa_core::monitor::HealthProbe;
use qalaa_core::runtime::RuntimeError;

use crate::{SshDocker, cmd};

/// The proxy writes this file in the SSH user's home (see `qalaa_core::proxy::config`).
const PROXY_STATUS: &str = qalaa_core::proxy::config::STATUS_PATH;

const FIXED_HEAD: &str = "echo '@@stat1'; head -n1 /proc/stat; sleep 1; \
     echo '@@stat2'; head -n1 /proc/stat; \
     echo '@@load'; cat /proc/loadavg 2>/dev/null; nproc 2>/dev/null; \
     echo '@@mem'; grep -E '^(MemTotal|MemAvailable):' /proc/meminfo; \
     echo '@@disk'; d=$(df -P -k -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs 2>/dev/null); r=$?; \
     printf '%s\\n' \"$d\" | tail -n +2; [ $r -eq 0 ] && echo ok; \
     echo '@@inode'; df -P -i -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs 2>/dev/null | tail -n +2; \
     echo '@@stats'; docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemPerc}}' 2>/dev/null; \
     echo '@@ctr'; if ids=$(docker ps -aq 2>/dev/null); then \
     if [ -z \"$ids\" ] || docker inspect -f '{{.Name}}|{{.State.Status}}|{{.RestartCount}}|{{.State.OOMKilled}}' $ids 2>/dev/null; \
     then echo ok; fi; fi; \
     echo '@@health'; t0=$(date +%s); ";

/// Probes run this many at a time, so apps that hang cost one timeout per batch, not one
/// each.
const PROBES_AT_ONCE: usize = 10;
/// No new batch of probes starts after this many seconds, so a server whose probes overrun
/// still reports its own numbers instead of looking unreachable.
const PROBE_BUDGET_SECS: u64 = 90;
/// What the script needs besides the probes, and what one batch of them can take.
const BASE_SECS: u64 = 40;
const BATCH_SECS: u64 = 4;
/// The longest one server's metrics command is given.
pub const METRICS_LIMIT_MAX: Duration =
    Duration::from_secs(BASE_SECS + PROBE_BUDGET_SECS + 2 * BATCH_SECS);

/// The whole script. Every step may fail without stopping the rest: a server without
/// Docker still reports its CPU, memory and disks.
pub fn metrics_script(probes: &[HealthProbe]) -> Result<String, RuntimeError> {
    let mut s = String::from(FIXED_HEAD);
    for batch in probes.chunks(PROBES_AT_ONCE) {
        s.push_str(&format!(
            "if [ $(($(date +%s) - t0)) -lt {PROBE_BUDGET_SECS} ]; then "
        ));
        for p in batch {
            let health = match &p.http {
                Some(t) => cmd::health(&p.container, t)?,
                None => cmd::running(&p.container)?,
            };
            // The subshell keeps the probe's `exit` from ending the script. Each answer is
            // one short line, so lines of probes running together do not mix.
            s.push_str(&format!(
                "{{ ( {health} ) >/dev/null 2>&1; echo '{}|'\"$?\"; }} & ",
                p.app
            ));
        }
        s.push_str("wait; fi; ");
    }
    s.push_str(&format!(
        "echo '@@proxy'; cat {} 2>/dev/null; echo '@@end'; exit 0",
        cmd::quote(PROXY_STATUS)
    ));
    Ok(s)
}

/// The time the script gets: its own numbers plus one batch timeout per batch of probes.
fn limit(probes: usize) -> Duration {
    let batches = probes.div_ceil(PROBES_AT_ONCE) as u64;
    Duration::from_secs(BASE_SECS.saturating_add(batches.saturating_mul(BATCH_SECS)))
        .min(METRICS_LIMIT_MAX)
}

/// A running container that Qalaa did not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovered {
    pub name: String,
    pub image: String,
    /// Published ports as `docker ps` prints them, for example `0.0.0.0:80->80/tcp`.
    pub ports: String,
    /// Status line, for example `Up 3 hours` or `Up 2 minutes (healthy)`.
    pub status: String,
}

/// Text from `docker ps` that is safe to show: trimmed, without control
/// characters, and no longer than 256 bytes. Anything else becomes empty, which
/// the page shows as an empty cell rather than a broken one.
fn clean_field(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() > 256 || trimmed.chars().any(|c| c.is_control()) {
        return String::new();
    }
    trimmed.to_owned()
}

/// Parses `cmd::LIST_ALL` output. Containers labelled `qalaa.managed=true` and stack
/// containers are left out, as are names that fail the container-name rule and images that are empty or oversized.
pub fn parse_unmanaged(out: &str) -> Vec<Discovered> {
    let mut found: Vec<Discovered> = out
        .lines()
        .filter_map(|line| {
            let mut f = line.split('\t');
            let (name, image, label) = (f.next()?.trim(), f.next()?.trim(), f.next().unwrap_or(""));
            let ports = clean_field(f.next().unwrap_or(""));
            let status = clean_field(f.next().unwrap_or(""));
            let ok = cmd::valid_container(name)
                && !image.is_empty()
                && image.len() <= 256
                && label.trim() != "true"
                && !name.starts_with("qalaa-stack-");
            ok.then(|| Discovered {
                name: name.to_owned(),
                image: image.to_owned(),
                ports,
                status,
            })
        })
        .collect();
    found.sort_by(|a, b| a.name.cmp(&b.name));
    found.dedup_by(|a, b| a.name == b.name);
    found
}

impl SshDocker {
    /// Running containers that are not managed by Qalaa.
    pub async fn unmanaged_containers(&self) -> Result<Vec<Discovered>, RuntimeError> {
        Ok(parse_unmanaged(&self.run(cmd::LIST_ALL).await?))
    }

    /// Runs the metrics script and returns what it printed.
    pub async fn collect_metrics(&self, probes: &[HealthProbe]) -> Result<String, RuntimeError> {
        let script = metrics_script(probes)?;
        self.run_with(&script, None, limit(probes.len())).await
    }

    /// Names of the running containers, checked against the container-name rule.
    pub async fn running_containers(&self) -> Result<Vec<String>, RuntimeError> {
        let out = self.run(cmd::LIST_RUNNING).await?;
        let mut names: Vec<String> = out
            .lines()
            .map(str::trim)
            .filter(|n| cmd::valid_container(n))
            .map(str::to_owned)
            .collect();
        names.sort();
        names.dedup();
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qalaa_core::deploy::{Expect, HealthTarget};
    use uuid::Uuid;

    #[test]
    fn ports_and_status_are_parsed() {
        let out = "web\tnginx:1\t\t0.0.0.0:80->80/tcp\tUp 3 hours\n";
        let found = parse_unmanaged(out);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].ports, "0.0.0.0:80->80/tcp");
        assert_eq!(found[0].status, "Up 3 hours");
    }

    #[test]
    fn a_missing_ports_and_status_column_gives_empty_fields() {
        assert!(parse_unmanaged("qalaa-stack-blog-web\tnginx:1\t\n").is_empty());
        let found = parse_unmanaged("web\tnginx:1\t\n");
        assert_eq!(found.len(), 1);
        assert!(found[0].ports.is_empty());
        assert!(found[0].status.is_empty());
    }

    #[test]
    fn oversized_or_control_ports_and_status_are_dropped() {
        let long = "9".repeat(300);
        let out = format!("web\tnginx:1\t\t{long}\tUp 3 hours\u{7}\n");
        let found = parse_unmanaged(&out);
        assert_eq!(found.len(), 1);
        assert!(found[0].ports.is_empty(), "oversized ports kept");
        assert!(found[0].status.is_empty(), "control characters kept");
    }

    #[test]
    fn managed_and_malformed_containers_are_not_discovered() {
        let out = "web\tnginx:1\t\nqalaa-app-1a2b\tapp@sha256:aa\ttrue\n-bad\tx\t\nnoimage\t\t\ndb\tpostgres:16\tfalse\nweb\tnginx:1\t\n";
        let names: Vec<_> = parse_unmanaged(out).into_iter().map(|d| d.name).collect();
        assert_eq!(names, vec!["db", "web"]);
    }

    fn probe(container: &str, path: &str) -> HealthProbe {
        HealthProbe {
            app: Uuid::from_u128(0xabc),
            container: container.into(),
            http: Some(HealthTarget {
                port: 8080,
                path: path.into(),
                expect: Expect::Ok2xx3xx,
            }),
        }
    }

    #[test]
    fn the_script_has_every_section_and_always_exits_zero() {
        let s = metrics_script(&[]).unwrap();
        for tag in [
            "@@stat1", "@@stat2", "@@load", "@@mem", "@@disk", "@@inode", "@@stats", "@@ctr",
            "@@health", "@@proxy", "@@end",
        ] {
            assert!(s.contains(tag), "{tag}");
        }
        // The core count follows the load line, and inodes use the same mounts as disks.
        assert!(s.contains("cat /proc/loadavg 2>/dev/null; nproc"));
        assert!(s.contains("df -P -i -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs"));
        assert!(s.ends_with("exit 0"));
        assert!(s.contains("'.qalaa/proxy/status.json'"));
    }

    #[test]
    fn a_probe_is_quoted_validated_and_run_in_a_subshell() {
        let s = metrics_script(&[probe("web-1", "/healthz")]).unwrap();
        let id = Uuid::from_u128(0xabc);
        assert!(s.contains(&format!("echo '{id}|'\"$?\"")));
        assert!(s.contains("'web-1'") && s.contains("'/healthz'"));
        assert!(s.contains("( st=$(docker inspect"));
    }

    #[test]
    fn a_probe_without_http_only_asks_whether_the_container_runs() {
        let mut p = probe("db-1", "/");
        p.http = None;
        let s = metrics_script(&[p.clone()]).unwrap();
        assert!(s.contains(
            "( st=$(docker inspect -f '{{.State.Running}}' 'db-1') && [ \"$st\" = true ] )"
        ));
        assert!(!s.contains("curl"));
        p.container = "a; rm -rf /".into();
        assert!(metrics_script(&[p]).is_err());
    }

    #[test]
    fn a_probe_accepts_only_what_the_app_accepts() {
        let mut p = probe("web-1", "/");
        p.http.as_mut().unwrap().expect = Expect::Ok2xx;
        let s = metrics_script(&[p]).unwrap();
        assert!(s.contains(&format!("in {}) exit 0", Expect::Ok2xx.shell_pattern())));
    }

    #[test]
    fn hostile_probes_stop_the_whole_script() {
        for bad in ["a; rm -rf /", "$(id)", "a b", "`id`", ""] {
            assert!(metrics_script(&[probe(bad, "/")]).is_err(), "{bad:?}");
            assert!(metrics_script(&[probe("ok", bad)]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_time_limit_grows_with_the_probes_but_stays_bounded() {
        assert_eq!(limit(0), Duration::from_secs(40));
        assert_eq!(limit(1), Duration::from_secs(44));
        assert_eq!(limit(40), Duration::from_secs(56));
        assert_eq!(limit(10_000), METRICS_LIMIT_MAX);
        // The last batch may start just before the budget ends and still has to finish.
        assert!(METRICS_LIMIT_MAX.as_secs() > BASE_SECS + PROBE_BUDGET_SECS);
    }

    /// Runs the real script with stand-ins for Docker and curl: every app hangs for a second.
    #[cfg(unix)]
    #[test]
    fn hung_apps_are_probed_together_and_each_still_gets_an_answer() {
        let probes: Vec<HealthProbe> = (0..25u128)
            .map(|i| {
                let mut p = probe(&format!("web-{i}"), "/");
                p.app = Uuid::from_u128(i + 1);
                p
            })
            .collect();
        let script = format!(
            "docker() {{ case \"$1\" in inspect) case \"$3\" in *Running*) echo true;; *) echo 10.0.0.2;; esac;; esac; }}; \
             curl() {{ sleep 1; return 28; }}; df() {{ :; }}; {}",
            metrics_script(&probes).unwrap()
        );
        let started = std::time::Instant::now();
        let out = std::process::Command::new("sh")
            .args(["-c", &script])
            .output()
            .unwrap();
        let took = started.elapsed();
        let text = String::from_utf8_lossy(&out.stdout);
        for p in &probes {
            assert!(text.contains(&format!("{}|97\n", p.app)), "{text}");
        }
        assert!(text.contains("@@end"));
        // One after another this is 25 seconds of probes; three batches are three.
        assert!(took < Duration::from_secs(15), "{took:?}");
    }
}
