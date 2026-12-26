//! The rule behind automatic rollback: after a deploy the new version is watched for a set
//! time, and when too many of the health probes the monitor takes of the app fail, the
//! previous version comes back. This file is the pure part (the settings checks and the
//! decision), so each rule is tested without a database or the clock. Errors are i18n keys.
//!
//! shortcut: the signal is the monitor's health probe of the app (one a minute), not the
//! share of 5xx answers: the proxy does not count answers per route. Upgrade when it does.

#[cfg(feature = "db")]
pub mod store;

/// Every i18n key a validator in this module can return. A test checks each one exists.
pub const ERROR_KEYS: &[&str] = &["autorollback.invalid.watch", "autorollback.invalid.percent"];

/// The monitor probes an app once a minute and a verdict needs MIN_PROBES, so a shorter watch
/// could end before it ever had enough probes.
pub const WATCH_MIN: u32 = 120;
pub const WATCH_MAX: u32 = 3600;
pub const WATCH_DEFAULT: u32 = 300;
pub const PERCENT_DEFAULT: u8 = 50;
/// Probes needed before the share means anything.
pub const MIN_PROBES: usize = 2;
/// Failed probes needed whatever the share: one failed probe is not a bad release.
pub const MIN_FAILED: usize = 2;

/// The settings of one app. Off by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watch {
    pub enabled: bool,
    pub watch_secs: u32,
    pub fail_percent: u8,
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            enabled: false,
            watch_secs: WATCH_DEFAULT,
            fail_percent: PERCENT_DEFAULT,
        }
    }
}

/// Seconds the new version is watched.
pub fn parse_watch(s: &str) -> Result<u32, &'static str> {
    s.trim()
        .parse::<u32>()
        .ok()
        .filter(|n| (WATCH_MIN..=WATCH_MAX).contains(n))
        .ok_or("autorollback.invalid.watch")
}

/// The failed share, in whole percent, 1 to 100.
pub fn parse_percent(s: &str) -> Result<u8, &'static str> {
    s.trim()
        .parse::<u8>()
        .ok()
        .filter(|n| (1..=100).contains(n))
        .ok_or("autorollback.invalid.percent")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing to act on yet: too few probes, or few enough failures.
    Keep,
    /// The share of failed probes reached the threshold.
    RollBack { failed: usize, total: usize },
}

/// `probes` are the app's health samples since the deploy: 1.0 healthy, anything lower failed.
pub fn decide(probes: &[f64], w: &Watch) -> Verdict {
    let total = probes.len();
    if !w.enabled || total < MIN_PROBES {
        return Verdict::Keep;
    }
    let failed = probes.iter().filter(|v| **v < 1.0).count();
    if failed >= MIN_FAILED && failed * 100 >= usize::from(w.fail_percent) * total {
        Verdict::RollBack { failed, total }
    } else {
        Verdict::Keep
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    fn on(percent: u8) -> Watch {
        Watch {
            enabled: true,
            fail_percent: percent,
            ..Watch::default()
        }
    }

    #[test]
    fn it_is_off_unless_switched_on() {
        assert_eq!(decide(&[0.0, 0.0, 0.0], &Watch::default()), Verdict::Keep);
    }

    #[test]
    fn one_probe_is_never_enough() {
        assert_eq!(decide(&[], &on(1)), Verdict::Keep);
        assert_eq!(decide(&[0.0], &on(1)), Verdict::Keep);
        assert_eq!(
            decide(&[0.0, 0.0], &on(100)),
            Verdict::RollBack {
                failed: 2,
                total: 2
            }
        );
    }

    #[test]
    fn one_failed_probe_is_never_enough_whatever_the_share() {
        assert_eq!(decide(&[1.0, 0.0], &on(50)), Verdict::Keep);
        assert_eq!(decide(&[1.0, 1.0, 1.0, 0.0], &on(1)), Verdict::Keep);
    }

    #[test]
    fn the_threshold_is_the_share_of_failed_probes_and_inclusive() {
        let probes = [1.0, 0.0, 1.0, 0.0];
        assert_eq!(
            decide(&probes, &on(50)),
            Verdict::RollBack {
                failed: 2,
                total: 4
            }
        );
        assert_eq!(decide(&probes, &on(51)), Verdict::Keep);
        assert_eq!(
            decide(&[1.0, 0.0, 1.0, 0.0], &on(25)),
            Verdict::RollBack {
                failed: 2,
                total: 4
            }
        );
        assert_eq!(decide(&[1.0, 1.0, 1.0, 1.0], &on(1)), Verdict::Keep);
    }

    #[test]
    fn settings_are_bounded() {
        assert_eq!(parse_watch(" 300 "), Ok(300));
        assert_eq!(parse_watch("120"), Ok(120));
        assert_eq!(parse_watch("3600"), Ok(3600));
        for bad in ["119", "3601", "0", "-5", "", "x", "1.5"] {
            assert_eq!(parse_watch(bad), Err("autorollback.invalid.watch"), "{bad}");
        }
        assert_eq!(parse_percent("1"), Ok(1));
        assert_eq!(parse_percent("100"), Ok(100));
        for bad in ["0", "101", "-1", "", "x", "50.5", "256"] {
            assert_eq!(
                parse_percent(bad),
                Err("autorollback.invalid.percent"),
                "{bad}"
            );
        }
    }

    #[test]
    fn every_error_key_is_translated() {
        let ar = parse(AR_JSON).unwrap();
        let en = parse(EN_JSON).unwrap();
        for k in ERROR_KEYS {
            assert!(ar.contains_key(*k) && en.contains_key(*k), "{k}");
        }
    }
}
