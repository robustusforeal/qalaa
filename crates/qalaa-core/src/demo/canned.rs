//! Canned text for the pages that would normally show output from a server: the app log
//! and the log of a deployment. Nothing here runs a command.

use super::wave::unit;

/// `YYYY-MM-DDTHH:MM:SSZ` for unix seconds (proleptic Gregorian, UTC).
pub fn iso(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

const PATHS: [&str; 6] = [
    "/health",
    "/api/items",
    "/api/orders",
    "/api/session",
    "/static/app.js",
    "/",
];

/// The last `lines` lines of an app's log, one every few seconds, ending at `now`.
pub fn app_log(app: &str, lines: u32, now: i64) -> String {
    let seed = app
        .bytes()
        .fold(17u64, |h, b| h.wrapping_mul(31) ^ u64::from(b));
    let mut out = String::new();
    for i in 0..lines {
        let back = i64::from(lines - 1 - i);
        let at = now - back * 7;
        let r = unit(seed, at / 7);
        let path = PATHS[(r * PATHS.len() as f64) as usize % PATHS.len()];
        let ms = 2 + (unit(seed ^ 9, at / 7) * 40.0) as u32;
        let (level, status) = if r > 0.985 {
            ("WARN", 429)
        } else {
            ("INFO", 200)
        };
        out.push_str(&format!(
            "{} {level} {app} GET {path} {status} {ms}ms\n",
            iso(at)
        ));
    }
    out
}

/// The log of one deployment. A failed one ends where the health check gave up.
pub fn deploy_log(app: &str, digest: &str, ok: bool) -> String {
    let short = digest.strip_prefix("sha256:").unwrap_or(digest);
    let short = &short[..short.len().min(12)];
    let mut s = format!(
        "pulling registry.{}/demo/{app}@sha256:{short}...\n\
         digest verified\n\
         starting container {app}-{short}\n\
         waiting for the health check on /health\n",
        super::content::DOMAIN
    );
    if ok {
        s.push_str("health check passed after 6s\nswitching traffic\nold container stopped\n");
    } else {
        s.push_str(
            "no answer after 15s\nno answer after 30s\nno answer after 60s\n\
             stopping the new container, the old one keeps serving\n",
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_formats_known_instants() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn the_log_has_the_asked_lines_and_is_repeatable() {
        let a = app_log("blog", 50, 1_700_000_000);
        assert_eq!(a.lines().count(), 50);
        assert_eq!(a, app_log("blog", 50, 1_700_000_000));
        assert!(
            a.lines()
                .last()
                .unwrap()
                .starts_with("2023-11-14T22:13:20Z")
        );
    }

    #[test]
    fn a_failed_deployment_says_why() {
        assert!(deploy_log("blog", "sha256:abcdef0123456789", false).contains("no answer"));
        assert!(deploy_log("blog", "sha256:abcdef0123456789", true).contains("passed"));
    }
}
