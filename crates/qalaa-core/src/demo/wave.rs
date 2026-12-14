//! Believable numbers as a pure function of (profile, time). No state and no clock: the
//! same input always gives the same sample, so the 30-day back-fill and the live
//! generator agree, and the tests need no mocks. Smooth value noise plus a daily rhythm
//! plus occasional spikes, always inside 0..=100.

use std::f64::consts::PI;

/// The splitmix64 finaliser. Good enough to spread a counter; not for secrets.
fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// A repeatable number in [0, 1) for `(seed, k)`.
pub fn unit(seed: u64, k: i64) -> f64 {
    let h = mix(seed ^ mix(k as u64));
    (h >> 11) as f64 / (1u64 << 53) as f64
}

/// Smooth noise in [-1, 1]: random knots joined by an ease curve.
fn smooth(seed: u64, x: f64) -> f64 {
    let i = x.floor();
    let f = x - i;
    let s = f * f * (3.0 - 2.0 * f);
    let a = unit(seed, i as i64) * 2.0 - 1.0;
    let b = unit(seed, i as i64 + 1) * 2.0 - 1.0;
    a + (b - a) * s
}

#[derive(Debug, Clone, Copy)]
pub struct Profile {
    pub seed: u64,
    pub base: f64,
    /// Height of the daily rhythm (busy afternoon, quiet night).
    pub daily: f64,
    /// Height of the slow wander.
    pub noise: f64,
    /// Chance that a half hour carries a spike.
    pub spike_chance: f64,
    pub spike: f64,
}

const HALF_HOUR: i64 = 1800;

/// The value at unix time `t`, in 0..=100.
pub fn value(p: &Profile, t: i64) -> f64 {
    let hours = t as f64 / 3600.0;
    // Peak around 14:00 UTC, trough around 02:00.
    let rhythm = p.daily * (2.0 * PI * (hours - 8.0) / 24.0).sin();
    let wander = p.noise * smooth(p.seed, t as f64 / 5400.0);
    let jitter = p.noise * 0.12 * smooth(p.seed ^ 0xA5A5, t as f64 / 90.0);
    let bucket = t.div_euclid(HALF_HOUR);
    let spike = if unit(p.seed ^ 0x5151, bucket) < p.spike_chance {
        let pos = (t - bucket * HALF_HOUR) as f64 / HALF_HOUR as f64;
        p.spike * (PI * pos).sin()
    } else {
        0.0
    };
    (p.base + rhythm + wander + jitter + spike).clamp(0.0, 100.0)
}

/// Disk fills slowly and drops back when "old logs are cleaned" every 25 days.
pub fn disk(seed: u64, base: f64, t: i64) -> f64 {
    let day = t.div_euclid(86_400);
    let into_cycle = (day + (seed % 25) as i64).rem_euclid(25) as f64;
    let jitter = 0.2 * smooth(seed, t as f64 / 3600.0);
    (base + into_cycle * 0.45 + jitter).clamp(0.0, 100.0)
}

/// Days left on a certificate: renewed when 15 days remain, so it never falls below 15.
pub fn tls_days_left(seed: u64, t: i64) -> f64 {
    let period = 60 * 86_400;
    let offset = (seed % 60) as i64 * 86_400;
    let into = (t + offset).rem_euclid(period) as f64;
    75.0 - into / 86_400.0
}

/// History only: a short outage on about one day in sixty-five, never in the live feed.
pub fn was_down(seed: u64, t: i64) -> bool {
    let day = t.div_euclid(86_400);
    unit(seed ^ 0xD0D0, day) < 0.015 && t.rem_euclid(86_400) < 5400
}

/// History only: a health probe that failed once in a while.
pub fn probe_blip(seed: u64, t: i64) -> bool {
    unit(seed ^ 0xB11B, t.div_euclid(300)) < 0.003
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(chance: f64) -> Profile {
        Profile {
            seed: 7,
            base: 30.0,
            daily: 10.0,
            noise: 8.0,
            spike_chance: chance,
            spike: 40.0,
        }
    }

    #[test]
    fn values_stay_between_0_and_100() {
        let hot = Profile {
            base: 95.0,
            spike: 80.0,
            ..p(0.5)
        };
        let cold = Profile {
            base: 1.0,
            daily: 30.0,
            ..p(0.5)
        };
        for prof in [hot, cold] {
            for t in (0..30 * 86_400).step_by(60) {
                let v = value(&prof, 1_700_000_000 + t);
                assert!((0.0..=100.0).contains(&v), "{v} at {t}");
            }
        }
    }

    #[test]
    fn the_same_input_gives_the_same_sample() {
        for t in [0, 59, 1_700_000_123, 1_800_000_000] {
            assert_eq!(value(&p(0.1), t), value(&p(0.1), t));
        }
        assert_ne!(
            value(&p(0.0), 1_700_000_000),
            value(&Profile { seed: 8, ..p(0.0) }, 1_700_000_000)
        );
    }

    #[test]
    fn spikes_happen_and_quiet_profiles_stay_low() {
        let day = 1_700_000_000;
        let top = |c: f64| {
            (0..3 * 86_400)
                .step_by(60)
                .map(|t| value(&p(c), day + t))
                .fold(0.0, f64::max)
        };
        assert!(top(0.3) > 55.0, "no spike in three days");
        assert!(top(0.0) < 55.0, "a quiet profile spiked");
    }

    #[test]
    fn the_curve_is_smooth_between_neighbouring_minutes() {
        let prof = p(0.0);
        for t in (0..86_400).step_by(60) {
            let a = value(&prof, 1_700_000_000 + t);
            let b = value(&prof, 1_700_000_060 + t);
            assert!((a - b).abs() < 4.0, "jump of {} at {t}", (a - b).abs());
        }
    }

    #[test]
    fn disk_and_certificates_stay_in_range() {
        for t in (0..120 * 86_400).step_by(3600) {
            let d = disk(3, 40.0, 1_700_000_000 + t);
            assert!((39.5..52.0).contains(&d), "{d}");
            let c = tls_days_left(3, 1_700_000_000 + t);
            assert!(c > 14.9 && c <= 75.0);
        }
    }

    #[test]
    fn history_has_outages_for_some_seeds_but_not_all_days() {
        let down = (0..365)
            .filter(|d| was_down(11, 1_700_000_000 + d * 86_400 - 1_700_000_000 % 86_400))
            .count();
        assert!(down > 0 && down < 30);
    }
}
