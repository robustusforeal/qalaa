//! Reads the text the metrics command prints. The command (built in `qalaa-ssh`) prints
//! sections that start with a line `@@name`. Anything that does not parse is skipped:
//! a missing tool or a changed format must never fail the whole round.

use uuid::Uuid;

use super::proxy_tls_samples;
use super::{Entity, Sample};
use crate::proxy::config::ProxyStatus;

/// More than this many containers or mounts in one round are ignored.
const MAX_ITEMS: usize = 300;

struct Cpu {
    total: u64,
    idle: u64,
}

fn cpu_line(line: &str) -> Option<Cpu> {
    let mut f = line.split_whitespace();
    if f.next()? != "cpu" {
        return None;
    }
    let v: Vec<u64> = f.take(8).map(|x| x.parse().ok()).collect::<Option<_>>()?;
    if v.len() < 5 {
        return None;
    }
    Some(Cpu {
        total: v.iter().sum(),
        idle: v[3] + v[4],
    })
}

fn cpu_pct(a: &str, b: &str) -> Option<f64> {
    let (a, b) = (cpu_line(a)?, cpu_line(b)?);
    let total = b.total.checked_sub(a.total).filter(|t| *t > 0)?;
    let idle = b.idle.saturating_sub(a.idle).min(total);
    Some(100.0 * (1.0 - idle as f64 / total as f64))
}

fn meminfo_kb(text: &str, key: &str) -> Option<f64> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .and_then(|r| {
            let mut f = r.split_whitespace();
            let n = f.next()?.parse().ok()?;
            // A value in another unit would be read as kilobytes and give a wrong percentage.
            (f.next() == Some("kB")).then_some(n)
        })
}

fn percent(s: &str) -> Option<f64> {
    s.trim()
        .strip_suffix('%')?
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
}

/// A mount point that is safe to keep: printable, short.
fn mount_ok(m: &str) -> bool {
    (1..=100).contains(&m.len())
        && m.starts_with('/')
        && !m.chars().any(char::is_control)
        && !m.split('/').any(|c| c == "..")
}

/// A mount, its use in percent, and what is still free in `df` units (KB for `df -k`).
fn disk(line: &str) -> Option<(String, f64, f64)> {
    // POSIX `df -P -k`: filesystem, blocks, used, available, capacity, mount (may hold spaces).
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 6 {
        return None;
    }
    let used: f64 = f[2].parse().ok()?;
    let avail: f64 = f[3].parse().ok()?;
    let total = used + avail;
    if total <= 0.0 {
        return None;
    }
    let mount = f[5..].join(" ");
    mount_ok(&mount).then_some((mount, 100.0 * used / total, avail))
}

/// The one-minute load from `/proc/loadavg`, whose line is `1m 5m 15m running/total pid`.
/// Anything else (a missing file leaves the core count as the first line) gives nothing.
fn loadavg_1m(line: &str) -> Option<f64> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let [one, five, fifteen, procs, _, ..] = f[..] else {
        return None;
    };
    let load = |s: &str| s.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0);
    if !procs.contains('/') || load(five).is_none() || load(fifteen).is_none() {
        return None;
    }
    load(one)
}

/// The output of `nproc`: a whole number of cores.
fn core_count(line: &str) -> Option<f64> {
    line.trim()
        .parse::<u32>()
        .ok()
        .filter(|n| (1..=4096).contains(n))
        .map(f64::from)
}

fn container_name_ok(n: &str) -> bool {
    (1..=128).contains(&n.len())
        && n.starts_with(|c: char| c.is_ascii_alphanumeric())
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// Reads one round. `now` (unix seconds) turns a certificate's issue time into days left.
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the steps of one operation, each failure handled where it happens"
)]
pub fn parse_snapshot(out: &str, now: i64) -> Vec<Sample> {
    let mut sections: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in out.lines() {
        if let Some(name) = line.strip_prefix("@@") {
            sections.push((name.trim(), Vec::new()));
        } else if let Some((_, lines)) = sections.last_mut() {
            lines.push(line);
        }
    }
    let get = |n: &str| -> &[&str] {
        sections
            .iter()
            .find(|(s, _)| *s == n)
            .map_or(&[][..], |(_, l)| l.as_slice())
    };

    let mut v = Vec::new();
    let mut push = |entity: Entity, metric: &'static str, value: f64| {
        if value.is_finite() {
            v.push(Sample {
                entity,
                metric,
                value,
            });
        }
    };

    if let (Some(a), Some(b)) = (get("stat1").first(), get("stat2").first())
        && let Some(p) = cpu_pct(a, b)
    {
        push(Entity::Server, "cpu_pct", p);
    }
    let load = get("load");
    if let Some(l1) = load.first().and_then(|l| loadavg_1m(l)) {
        push(Entity::Server, "load1", l1);
        if let Some(cores) = load.get(1).and_then(|l| core_count(l)) {
            push(Entity::Server, "load_per_core", l1 / cores);
        }
    }
    let mem = get("mem").join("\n");
    if let (Some(total), Some(avail)) = (
        meminfo_kb(&mem, "MemTotal"),
        meminfo_kb(&mem, "MemAvailable"),
    ) && total > 0.0
    {
        push(
            Entity::Server,
            "mem_pct",
            (100.0 * (1.0 - avail / total)).clamp(0.0, 100.0),
        );
        push(Entity::Server, "mem_free_mb", avail / 1024.0);
    }
    for l in get("disk").iter().take(MAX_ITEMS) {
        // Listed even without a usable size: it is still there.
        let f: Vec<&str> = l.split_whitespace().collect();
        if let Some(mount) = f.get(5..).map(|m| m.join(" "))
            && mount_ok(&mount)
        {
            push(Entity::Disk(mount), "mount_listed", 1.0);
        }
        if let Some((mount, pct, free_kb)) = disk(l) {
            // Only the root mount: it is what an install is checked against.
            if mount == "/" {
                push(
                    Entity::Disk(mount.clone()),
                    "disk_free_mb",
                    free_kb / 1024.0,
                );
            }
            push(Entity::Disk(mount), "disk_pct", pct);
        }
    }
    // `df -P -i` has the same columns as `df -P -k`, counting inodes. A mount without
    // inode counts (some network disks print `-`) fails to parse and is skipped.
    for l in get("inode").iter().take(MAX_ITEMS) {
        if let Some((mount, pct, _)) = disk(l) {
            push(Entity::Disk(mount), "inode_pct", pct);
        }
    }
    // A list that was read whole: only then does a missing entry mean it was removed.
    for (section, marker) in [("disk", "mounts_listed"), ("ctr", "containers_listed")] {
        let lines = get(section);
        if lines.len() <= MAX_ITEMS && lines.iter().any(|l| l.trim() == "ok") {
            push(Entity::Server, marker, 1.0);
        }
    }
    for l in get("stats").iter().take(MAX_ITEMS) {
        let f: Vec<&str> = l.split('|').collect();
        if let [name, cpu, mem] = f[..]
            && container_name_ok(name)
        {
            if let Some(c) = percent(cpu) {
                push(Entity::Container(name.into()), "container_cpu_pct", c);
            }
            if let Some(m) = percent(mem) {
                push(Entity::Container(name.into()), "container_mem_pct", m);
            }
        }
    }
    for l in get("ctr").iter().take(MAX_ITEMS) {
        let f: Vec<&str> = l.split('|').collect();
        // The fourth field (`OOMKilled`) is optional: a line without it still counts.
        if let [name, state, restarts, rest @ ..] = &f[..] {
            let name = name.trim_start_matches('/');
            if container_name_ok(name) {
                push(Entity::Container(name.into()), "container_listed", 1.0);
            }
            if container_name_ok(name)
                && let Ok(r) = restarts.trim().parse::<u32>()
            {
                let running = if state.trim() == "running" { 1.0 } else { 0.0 };
                push(Entity::Container(name.into()), "container_running", running);
                push(
                    Entity::Container(name.into()),
                    "container_restart_count",
                    f64::from(r),
                );
                if let [oom] = rest {
                    push(
                        Entity::Container(name.into()),
                        "container_oom",
                        f64::from(u8::from(oom.trim() == "true")),
                    );
                }
            }
        }
    }
    for l in get("health").iter().take(MAX_ITEMS) {
        if let Some((app, rc)) = l.split_once('|')
            && let Ok(app) = Uuid::parse_str(app.trim())
            && let Ok(rc) = rc.trim().parse::<i32>()
        {
            push(
                Entity::App(app),
                "app_health_ok",
                f64::from(u8::from(rc == 0)),
            );
        }
    }
    let proxy = get("proxy").join("\n");
    if let Some(status) = ProxyStatus::parse(&proxy) {
        push(Entity::Server, "certs_listed", 1.0);
        // Whatever its state: a certificate that stopped being valid is not a removed one.
        for c in status.certs.into_iter().filter(|c| c.host.len() <= 253) {
            push(Entity::Tls(c.host), "cert_listed", 1.0);
        }
    }
    for (host, days) in proxy_tls_samples(&proxy, now) {
        push(Entity::Tls(host), "tls_days_left", days);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = "0b0a0a0a-0000-4000-8000-00000000000a";

    fn sample_output() -> String {
        format!(
            "@@stat1\ncpu  100 0 100 700 100 0 0 0 0 0\n\
             @@stat2\ncpu  200 0 200 750 150 0 0 0 0 0\n\
             @@load\n0.52 0.58 0.59 1/345 12345\n4\n\
             @@mem\nMemTotal:        8000000 kB\nMemAvailable:    2000000 kB\n\
             @@disk\n/dev/sda1 100000 90000 10000 90% /\n/dev/sdb1 500000 100000 400000 20% /mnt/data disk\ntmpfs 0 0 0 0% /zero\n\
             @@inode\n/dev/sda1 1000 900 100 90% /\nnas:/x - - - - /mnt/nas\n/dev/sdb1 0 0 0 - /mnt/zero\n\
             @@stats\nweb-1|12.50%|3.25%\nbad name|1%|1%\ndb|--|--\n\
             @@ctr\n/web-1|running|2|false\n/db|exited|7|true\n/weird|running|x\nok\n\
             @@health\n{APP}|0\n{APP}x|0\nnot-a-uuid|1\n\
             @@proxy\nnot json\n\
             @@end\n"
        )
    }

    fn find(v: &[Sample], e: &Entity, m: &str) -> Option<f64> {
        v.iter()
            .find(|s| &s.entity == e && s.metric == m)
            .map(|s| s.value)
    }

    #[test]
    fn reads_every_section() {
        let v = parse_snapshot(&sample_output(), 0);
        // delta total 300, delta idle 100 => 66.7% busy
        let cpu = find(&v, &Entity::Server, "cpu_pct").unwrap();
        assert!((cpu - 100.0 * 200.0 / 300.0).abs() < 1e-9, "{cpu}");
        assert!((find(&v, &Entity::Server, "load1").unwrap() - 0.52).abs() < 1e-9);
        assert!((find(&v, &Entity::Server, "mem_pct").unwrap() - 75.0).abs() < 1e-9);
        let free = find(&v, &Entity::Server, "mem_free_mb").unwrap();
        assert!((free - 2_000_000.0 / 1024.0).abs() < 1e-9);
        let free = find(&v, &Entity::Disk("/".into()), "disk_free_mb").unwrap();
        assert!((free - 10_000.0 / 1024.0).abs() < 1e-9);
        assert!(find(&v, &Entity::Disk("/mnt/data disk".into()), "disk_free_mb").is_none());
        assert!((find(&v, &Entity::Disk("/".into()), "disk_pct").unwrap() - 90.0).abs() < 1e-9);
        assert!(
            (find(&v, &Entity::Disk("/mnt/data disk".into()), "disk_pct").unwrap() - 20.0).abs()
                < 1e-9
        );
        assert!(find(&v, &Entity::Disk("/zero".into()), "disk_pct").is_none());
        assert!((find(&v, &Entity::Server, "load_per_core").unwrap() - 0.13).abs() < 1e-9);
        let root = Entity::Disk("/".into());
        assert!((find(&v, &root, "inode_pct").unwrap() - 90.0).abs() < 1e-9);
        // Disk samples are unchanged by the inode ones.
        assert!((find(&v, &root, "disk_pct").unwrap() - 90.0).abs() < 1e-9);
        for skipped in ["/mnt/nas", "/mnt/zero"] {
            let e = Entity::Disk(skipped.into());
            assert!(find(&v, &e, "inode_pct").is_none(), "{skipped}");
        }
        let web = Entity::Container("web-1".into());
        assert!((find(&v, &web, "container_cpu_pct").unwrap() - 12.5).abs() < 1e-9);
        assert!((find(&v, &web, "container_mem_pct").unwrap() - 3.25).abs() < 1e-9);
        assert_eq!(find(&v, &web, "container_running"), Some(1.0));
        assert_eq!(find(&v, &web, "container_restart_count"), Some(2.0));
        let db = Entity::Container("db".into());
        assert_eq!(find(&v, &db, "container_running"), Some(0.0));
        assert_eq!(find(&v, &db, "container_restart_count"), Some(7.0));
        assert_eq!(find(&v, &web, "container_oom"), Some(0.0));
        assert_eq!(find(&v, &db, "container_oom"), Some(1.0));
        assert!(
            find(&v, &db, "container_cpu_pct").is_none(),
            "-- is skipped"
        );
        assert!(
            v.iter()
                .all(|s| s.entity != Entity::Container("bad name".into())),
            "unsafe names are dropped"
        );
        let app = Entity::App(Uuid::parse_str(APP).unwrap());
        assert_eq!(find(&v, &app, "app_health_ok"), Some(1.0));
        assert_eq!(find(&v, &Entity::Server, "containers_listed"), Some(1.0));
        // The disk list has no `ok` line: `df` failed, so no mount counts as removed.
        assert_eq!(find(&v, &Entity::Server, "mounts_listed"), None);
    }

    #[test]
    fn load_per_core_needs_a_good_load_line_and_a_core_count() {
        let one = |out: &str| find(&parse_snapshot(out, 0), &Entity::Server, "load_per_core");
        let good = "@@load\n2.00 1.00 0.50 1/345 12345\n4\n";
        assert!((one(good).unwrap() - 0.5).abs() < 1e-9);
        for bad in [
            // No core count.
            "@@load\n2.00 1.00 0.50 1/345 12345\n",
            // A bad core count.
            "@@load\n2.00 1.00 0.50 1/345 12345\n0\n",
            "@@load\n2.00 1.00 0.50 1/345 12345\nmany\n",
            "@@load\n2.00 1.00 0.50 1/345 12345\n4097\n",
            // The load file is missing: the core count would be read as the load.
            "@@load\n4\n",
            // Odd load lines.
            "@@load\n\n4\n",
            "@@load\nx 1.00 0.50 1/345 12345\n4\n",
            "@@load\n-1.00 1.00 0.50 1/345 12345\n4\n",
            "@@load\nNaN 1.00 0.50 1/345 12345\n4\n",
            "@@load\n2.00 1.00 0.50 345 12345\n4\n",
            "@@load\n2.00 1.00\n4\n",
        ] {
            assert_eq!(one(bad), None, "{bad:?}");
        }
        // Without the core count the plain load is still stored.
        let v = parse_snapshot("@@load\n2.00 1.00 0.50 1/345 12345\n", 0);
        assert_eq!(find(&v, &Entity::Server, "load1"), Some(2.0));
    }

    #[test]
    fn inode_lines_skip_mounts_without_counts() {
        let out = "@@inode\n/dev/a 1000 250 750 25% /\n\
                   nas:/x - - - - /mnt/nas\n\
                   /dev/b 0 0 0 - /mnt/b\n\
                   /dev/c 10 5 5 50% /bad/../path\n\
                   short line\n";
        let v = parse_snapshot(out, 0);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].entity, Entity::Disk("/".into()));
        assert_eq!(v[0].metric, "inode_pct");
        assert!((v[0].value - 25.0).abs() < 1e-9);
    }

    #[test]
    fn cpu_line_reads_good_lines_and_refuses_odd_ones() {
        let c = cpu_line("cpu  1 2 3 4 5").unwrap();
        assert_eq!((c.total, c.idle), (15, 9), "five fields are enough");
        let c = cpu_line("cpu 1 1 1 1 1 1 1 1 99 99").unwrap();
        assert_eq!(c.total, 8, "only the first eight fields count");
        for bad in [
            "",
            "cpu",
            "cpu 1 2 3 4",     // too few fields
            "cpu0 1 2 3 4 5",  // a single core, not the total line
            "cpu 1 2 x 4 5",   // non-numeric field
            "cpu 1 2 3 4 -5",  // negative
            "cpu 1 2 3 4 5.5", // not an integer
            "mem 1 2 3 4 5",
            "cpu 1 2 3 4 18446744073709551616", // overflows u64
        ] {
            assert!(cpu_line(bad).is_none(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn meminfo_kb_reads_kilobyte_values_only() {
        let text = "MemTotal:        8000000 kB\nMemAvailable:    2000000 kB\n";
        assert_eq!(meminfo_kb(text, "MemTotal"), Some(8_000_000.0));
        assert_eq!(meminfo_kb(text, "MemAvailable"), Some(2_000_000.0));
        assert!(meminfo_kb(text, "MemFree").is_none(), "missing key");
        assert!(meminfo_kb("MemTotal: 8000000 kB\n", "MemAvailable").is_none());
        assert!(
            meminfo_kb("MemAvailable: 100\n", "MemAvailable").is_none(),
            "no unit"
        );
        assert!(
            meminfo_kb("MemAvailable: 100 MB\n", "MemAvailable").is_none(),
            "wrong unit"
        );
        assert!(meminfo_kb("MemAvailable: lots kB\n", "MemAvailable").is_none());
        assert!(
            meminfo_kb("MemAvailable:\n", "MemAvailable").is_none(),
            "no value"
        );
        assert!(meminfo_kb("MemAvailableX: 5 kB\n", "MemAvailable").is_none());
        assert!(meminfo_kb("", "MemTotal").is_none());
    }

    #[test]
    fn mount_ok_keeps_clean_absolute_paths_only() {
        for good in ["/", "/mnt/data", "/mnt/data disk", "/a..b"] {
            assert!(mount_ok(good), "{good:?} must be kept");
        }
        let long = format!("/{}", "a".repeat(100));
        for bad in [
            "",
            "mnt/data",    // not absolute
            "/mnt/../etc", // parent step
            "/..",
            "/mnt/..",
            "/a\nb", // control character
            "/a\0b",
            long.as_str(), // 101 bytes
        ] {
            assert!(!mount_ok(bad), "{bad:?} must be refused");
        }
    }

    #[test]
    fn container_name_ok_refuses_anything_a_shell_could_misread() {
        for good in ["web-1", "a", "my_app.v2", "0db"] {
            assert!(container_name_ok(good), "{good:?} must be kept");
        }
        let long = "a".repeat(129);
        for bad in [
            "",
            "web 1",
            "web\"1",
            "web'1",
            "web;rm",
            "$(id)",
            "a`b",
            "-web",
            ".web",
            "a/b",
            "wéb",
            long.as_str(),
        ] {
            assert!(!container_name_ok(bad), "{bad:?} must be refused");
        }
    }

    #[test]
    fn a_failing_health_probe_is_zero() {
        let out = format!("@@health\n{APP}|22\n");
        let v = parse_snapshot(&out, 0);
        assert_eq!(v.len(), 1);
        assert!(v[0].value.abs() < f64::EPSILON);
    }

    #[test]
    fn garbage_and_empty_output_give_nothing() {
        assert!(parse_snapshot("", 0).is_empty());
        assert!(parse_snapshot("hello\nworld\n@@disk\nnot a df line\n", 0).is_empty());
        assert!(parse_snapshot("@@stat1\ncpu 1 2\n@@stat2\ncpu 1 2\n", 0).is_empty());
    }

    #[test]
    fn identical_cpu_counters_give_no_cpu_sample() {
        let out = "@@stat1\ncpu 1 1 1 1 1 0 0 0\n@@stat2\ncpu 1 1 1 1 1 0 0 0\n";
        assert!(parse_snapshot(out, 0).is_empty());
    }

    #[test]
    fn a_mount_or_container_with_unreadable_figures_is_still_listed() {
        let v = parse_snapshot(
            "@@disk\ntmpfs 0 0 0 - /run/empty\nok\n@@ctr\n/web|running|?|false\nok\n",
            0,
        );
        let listed = |e: Entity| v.iter().any(|s| s.entity == e);
        assert!(listed(Entity::Disk("/run/empty".into())));
        assert!(listed(Entity::Container("web".into())));
    }

    #[test]
    fn certificate_days_come_from_the_proxy_status_file() {
        let expires = 1_700_000_000u64;
        let out = format!(
            "@@proxy\n{{\"config_version\":3,\"certs\":[\
             {{\"host\":\"a.example.com\",\"state\":\"valid\",\"issued_at\":1,\"expires_at\":{expires},\"error\":null}},\
             {{\"host\":\"b.example.com\",\"state\":\"pending\",\"issued_at\":null,\"expires_at\":null,\"error\":null}}]}}\n"
        );
        let now = i64::try_from(expires).unwrap() - 10 * 86_400;
        let mut v = parse_snapshot(&out, now);
        // Both hosts are listed, whatever their state, so neither counts as removed.
        assert_eq!(v.iter().filter(|s| s.metric == "cert_listed").count(), 2);
        v.retain(|s| s.metric == "tls_days_left");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].entity, Entity::Tls("a.example.com".into()));
        assert!((v[0].value - 10.0).abs() < 1e-9, "{}", v[0].value);
    }

    #[test]
    fn an_old_status_file_without_expiry_gives_no_certificate_sample() {
        let out = "@@proxy\n{\"config_version\":3,\"certs\":[\
                   {\"host\":\"a.example.com\",\"state\":\"valid\",\"issued_at\":1700000000,\"error\":null}]}\n";
        let v = parse_snapshot(out, 1_700_000_000);
        assert!(v.iter().all(|s| s.metric != "tls_days_left"));
    }
}
