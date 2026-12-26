//! Timings of the request and deploy paths, with the standard library only (no benchmark
//! crate, so no new dependency). Run with `cargo bench -p qalaa-core --bench hot_paths`;
//! CI only builds it (`cargo bench --workspace --no-run`). See docs/development.md for what
//! to compare the numbers against.

use std::hint::black_box;
use std::time::{Duration, Instant};

use qalaa_core::activity::Filter;
use qalaa_core::cron::{Cron, Zone, next_run};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::monitor::parse::parse_snapshot;
use qalaa_core::proxy::config::{Access, MAX_ROUTES, RouteConfig, RouteEntry};

/// Runs `f` until about a quarter of a second has passed and prints the mean per call.
fn bench<T>(name: &str, mut f: impl FnMut() -> T) {
    for _ in 0..3 {
        black_box(f());
    }
    let budget = Duration::from_millis(250);
    let start = Instant::now();
    let mut runs: u32 = 0;
    while start.elapsed() < budget {
        black_box(f());
        runs += 1;
    }
    let mean = start.elapsed() / runs.max(1);
    println!("{name:<44} {mean:>12.2?} per call ({runs} runs)");
}

/// The route file at its limit, as the proxy reads it.
fn route_file() -> String {
    let entries: Vec<RouteEntry> = (0..MAX_ROUTES)
        .map(|i| RouteEntry {
            host: format!("app{i}.example.com"),
            container: format!("web-{i}"),
            port: 8080,
            access: Access::default(),
        })
        .collect();
    match RouteConfig::generate(1, &entries) {
        Ok(c) => c.render(),
        Err(e) => panic!("fixture routes are invalid: {e:?}"),
    }
}

/// One round of the monitor script: the unit-test fixture's sections, with 50 containers
/// and 10 mounts.
fn snapshot() -> String {
    let mut s = String::from(
        "@@stat1\ncpu  100 0 100 700 100 0 0 0 0 0\n\
         @@stat2\ncpu  200 0 200 750 150 0 0 0 0 0\n\
         @@load\n0.52 0.58 0.59 1/345 12345\n4\n\
         @@mem\nMemTotal:        8000000 kB\nMemAvailable:    2000000 kB\n@@disk\n",
    );
    for m in 0..10 {
        s.push_str(&format!("/dev/sd{m}1 100000 90000 10000 90% /mnt/m{m}\n"));
    }
    s.push_str("@@stats\n");
    for c in 0..50 {
        s.push_str(&format!("web-{c}|12.50%|3.25%\n"));
    }
    s.push_str("@@ctr\n");
    for c in 0..50 {
        s.push_str(&format!("/web-{c}|running|2|false\n"));
    }
    s.push_str("@@end\n");
    s
}

fn main() {
    let routes = route_file();
    bench("route file parse, 1000 routes", || {
        RouteConfig::parse(&routes)
    });

    let snap = snapshot();
    bench("monitor snapshot, 50 containers 10 mounts", || {
        parse_snapshot(&snap, 1_700_000_000)
    });

    let Ok(cron) = Cron::parse("15 3 * * 1-5") else {
        panic!("fixture cron is invalid");
    };
    bench("cron next run, weekdays 03:15 UTC", || {
        next_run(&cron, Zone::UTC, 1_700_000_000)
    });

    bench("i18n key lookup", || t(Locale::Ar, "nav.logout"));

    bench("activity filter parse", || {
        Filter::parse(
            Some("failure"),
            Some("2026-01-01"),
            Some("2026-03-31"),
            Some("1767225600"),
            Some("app.deploy"),
            Some("owner"),
        )
    });
}
