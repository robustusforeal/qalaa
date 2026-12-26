//! The public status page, the pure part: what an Admin may type, how a probe history
//! becomes a state, an uptime figure and a list of incidents. The structs at the bottom are
//! the only data that may reach an unauthenticated visitor, and they hold nothing but a
//! chosen name, a state, a percentage and incident times.

#[cfg(feature = "db")]
pub mod health_store;
#[cfg(feature = "db")]
pub mod store;

/// The page summarises this many days.
pub const DAYS: i64 = 90;
/// A health sample older than this means the state is unknown, not up.
pub const STALE_SECS: f64 = 300.0;
/// Most incidents shown per monitor.
pub const MAX_INCIDENTS: usize = 5;

/// A slug is 3 to 40 characters: lower case letters, digits and inner hyphens.
pub fn parse_slug(s: &str) -> Result<String, &'static str> {
    let ok = (3..=40).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-');
    if ok {
        Ok(s.to_owned())
    } else {
        Err("status.error.slug")
    }
}

fn text(s: &str, max: usize, key: &'static str) -> Result<String, &'static str> {
    let s = s.trim();
    if s.is_empty() || s.chars().count() > max || s.chars().any(char::is_control) {
        return Err(key);
    }
    Ok(s.to_owned())
}

pub fn parse_title(s: &str) -> Result<String, &'static str> {
    text(s, 80, "status.error.title")
}

/// The public name of one monitor.
pub fn parse_name(s: &str) -> Result<String, &'static str> {
    text(s, 60, "status.error.name")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Up,
    Down,
    Unknown,
}

/// `sample` is the newest `app_health_ok` value (1 healthy, 0 not) and its age in seconds.
pub fn state_of(sample: Option<(f64, f64)>) -> State {
    match sample {
        Some((_, age)) if age > STALE_SECS => State::Unknown,
        Some((v, _)) if v >= 1.0 => State::Up,
        Some(_) => State::Down,
        None => State::Unknown,
    }
}

/// Share of healthy probes, rounded down to two decimals so 99.999 never shows as 100.
pub fn uptime_pct(ok: i64, total: i64) -> Option<f64> {
    if total <= 0 {
        return None;
    }
    Some((ok.clamp(0, total) as f64 * 10_000.0 / total as f64).floor() / 100.0)
}

/// One outage, in unix seconds. `end` is empty while it lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Incident {
    pub start: i64,
    pub end: Option<i64>,
}

/// Pairs `(firing, time)` events, oldest first, into incidents. A resolve without a start
/// and a second start inside an open incident are ignored.
pub fn incidents(events: &[(bool, i64)]) -> Vec<Incident> {
    let mut out: Vec<Incident> = Vec::new();
    for &(firing, at) in events {
        match (firing, out.last_mut()) {
            (true, Some(Incident { end: None, .. })) => {}
            (true, _) => out.push(Incident {
                start: at,
                end: None,
            }),
            (false, Some(last @ Incident { end: None, .. })) => last.end = Some(at),
            (false, _) => {}
        }
    }
    out
}

/// `2026-12-14 09:05 UTC`.
pub fn format_utc(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // Civil date from a day count (Howard Hinnant's algorithm).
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
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        secs / 3600,
        secs % 3600 / 60
    )
}

/// One monitor as a visitor sees it. There is no field for an id, a host, an image, an
/// error text or a metric value, so none of them can be published by mistake.
#[derive(Debug, Clone, PartialEq)]
pub struct PublicMonitor {
    pub name: String,
    pub state: State,
    pub uptime_pct: Option<f64>,
    /// Newest first, at most `MAX_INCIDENTS`.
    pub incidents: Vec<Incident>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PublicPage {
    pub title: String,
    pub monitors: Vec<PublicMonitor>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_are_plain_and_short() {
        assert!(parse_slug("status").is_ok());
        assert!(parse_slug("my-team-2").is_ok());
        let long = "a".repeat(41);
        for bad in [
            "", "ab", "-abc", "abc-", "ABC", "a b c", "a/b", "a.b", "../x", "ééé", &long,
        ] {
            assert!(parse_slug(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn titles_and_names_are_trimmed_and_bounded() {
        assert_eq!(parse_title("  Acme status ").unwrap(), "Acme status");
        assert!(parse_title("").is_err());
        assert!(parse_title("   ").is_err());
        assert!(parse_title(&"x".repeat(81)).is_err());
        assert!(parse_name("a\nb").is_err());
        assert!(parse_name(&"x".repeat(61)).is_err());
        assert!(parse_name(&"ش".repeat(60)).is_ok());
    }

    #[test]
    fn a_stale_or_missing_sample_is_unknown_never_up() {
        assert_eq!(state_of(Some((1.0, 30.0))), State::Up);
        assert_eq!(state_of(Some((0.0, 30.0))), State::Down);
        assert_eq!(state_of(Some((1.0, 301.0))), State::Unknown);
        assert_eq!(state_of(None), State::Unknown);
    }

    #[test]
    fn uptime_rounds_down_and_has_no_value_without_samples() {
        assert_eq!(uptime_pct(0, 0), None);
        assert_eq!(uptime_pct(100, 100), Some(100.0));
        assert_eq!(uptime_pct(99_999, 100_000), Some(99.99));
        assert_eq!(uptime_pct(1, 3), Some(33.33));
        assert_eq!(uptime_pct(5, 3), Some(100.0));
    }

    #[test]
    fn incidents_pair_up_and_ignore_strays() {
        let ev = [
            (false, 1),
            (true, 10),
            (true, 12),
            (false, 20),
            (false, 25),
            (true, 30),
        ];
        assert_eq!(
            incidents(&ev),
            vec![
                Incident {
                    start: 10,
                    end: Some(20)
                },
                Incident {
                    start: 30,
                    end: None
                },
            ]
        );
        assert!(incidents(&[]).is_empty());
    }

    #[test]
    fn times_print_as_utc() {
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc(1_781_425_500), "2026-06-14 08:25 UTC");
        assert_eq!(format_utc(951_868_740), "2000-02-29 23:59 UTC");
    }
}
