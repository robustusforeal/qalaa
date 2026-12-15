//! Per-domain request rate limit: one token bucket per (domain, client address).
//!
//! Memory is bounded two ways: a bucket that has refilled completely is the same as no
//! bucket, so it is dropped by a periodic sweep (a bucket not seen for `IDLE_MAX` goes
//! too), and the table never holds more than `max` buckets.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use qalaa_core::proxy_config::RateLimit;

/// Most buckets kept at once.
pub const MAX_TRACKED: usize = 100_000;
/// A bucket not touched for this long is dropped even if it has not refilled.
const IDLE_MAX: Duration = Duration::from_secs(3600);
/// The table is swept for dead buckets at most this often.
const SWEEP_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    /// Refused; the client may try again after this many seconds (at least 1).
    Limited {
        retry_after_secs: u64,
    },
}

struct Bucket {
    tokens: f64,
    last: Instant,
    /// When the bucket has refilled completely and can be forgotten.
    full_at: Instant,
}

struct State {
    buckets: HashMap<(String, IpAddr), Bucket>,
    last_sweep: Instant,
}

pub struct RateLimiter {
    max: usize,
    state: Mutex<State>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(MAX_TRACKED)
    }
}

/// An IPv6 client can pick any address in its /64, so the whole /64 shares one bucket.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) & (!0u128 << 64))),
        v4 => v4,
    }
}

impl RateLimiter {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            state: Mutex::new(State {
                buckets: HashMap::new(),
                last_sweep: Instant::now(),
            }),
        }
    }

    /// Takes one token for `ip` on `host`. The limit comes with every call, so a changed
    /// limit applies at once and the connection that carries it is not touched.
    pub fn check(&self, host: &str, ip: IpAddr, rate: &RateLimit, now: Instant) -> Verdict {
        // Config validation refuses these; never divide by zero if one slips through.
        if !rate.is_valid() {
            return Verdict::Allowed;
        }
        let (rps, cap) = (f64::from(rate.rps), f64::from(rate.burst));
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if now.saturating_duration_since(st.last_sweep) >= SWEEP_EVERY {
            st.buckets
                .retain(|_, b| now < b.full_at && now.saturating_duration_since(b.last) < IDLE_MAX);
            st.last_sweep = now;
        }
        let key = (host.to_owned(), client_key(ip));
        if st.buckets.len() >= self.max && !st.buckets.contains_key(&key) {
            // shortcut: when the table is full of live buckets a new address goes
            // uncounted so the counted ones keep their state; upgrade to an LRU if seen.
            return Verdict::Allowed;
        }
        let b = st.buckets.entry(key).or_insert(Bucket {
            tokens: cap,
            last: now,
            full_at: now,
        });
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * rps).min(cap);
        b.last = now;
        let verdict = if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Verdict::Allowed
        } else {
            let wait = ((1.0 - b.tokens) / rps).ceil().max(1.0);
            // The wait is at most 1 second here, as a token needs 1/rps (rps >= 1).
            Verdict::Limited {
                retry_after_secs: wait as u64,
            }
        };
        b.full_at = now + Duration::from_secs_f64(((cap - b.tokens) / rps).max(0.0));
        verdict
    }

    /// How many buckets are held. For tests and metrics.
    pub fn tracked(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .buckets
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "a.example.com";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn rate(rps: u32, burst: u32) -> RateLimit {
        RateLimit { rps, burst }
    }

    #[test]
    fn a_burst_passes_then_the_client_is_limited_with_a_retry_time() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let r = rate(2, 3);
        for _ in 0..3 {
            assert_eq!(l.check(HOST, ip("203.0.113.1"), &r, t), Verdict::Allowed);
        }
        assert_eq!(
            l.check(HOST, ip("203.0.113.1"), &r, t),
            Verdict::Limited {
                retry_after_secs: 1
            }
        );
    }

    #[test]
    fn tokens_come_back_at_the_configured_rate() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let r = rate(2, 2);
        let c = ip("203.0.113.1");
        assert_eq!(l.check(HOST, c, &r, t), Verdict::Allowed);
        assert_eq!(l.check(HOST, c, &r, t), Verdict::Allowed);
        assert!(matches!(l.check(HOST, c, &r, t), Verdict::Limited { .. }));
        // Half a second at 2 per second is one token.
        let half = t + Duration::from_millis(500);
        assert_eq!(l.check(HOST, c, &r, half), Verdict::Allowed);
        assert!(matches!(
            l.check(HOST, c, &r, half),
            Verdict::Limited { .. }
        ));
        // A long pause never banks more than the burst.
        let later = t + Duration::from_secs(600);
        for _ in 0..2 {
            assert_eq!(l.check(HOST, c, &r, later), Verdict::Allowed);
        }
        assert!(matches!(
            l.check(HOST, c, &r, later),
            Verdict::Limited { .. }
        ));
    }

    #[test]
    fn a_slow_rate_tells_the_client_to_wait_longer() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let r = rate(1, 1);
        assert_eq!(l.check(HOST, ip("198.51.100.4"), &r, t), Verdict::Allowed);
        assert_eq!(
            l.check(HOST, ip("198.51.100.4"), &r, t + Duration::from_millis(100)),
            Verdict::Limited {
                retry_after_secs: 1
            }
        );
    }

    #[test]
    fn clients_and_domains_have_their_own_buckets() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let r = rate(1, 1);
        assert_eq!(l.check(HOST, ip("203.0.113.1"), &r, t), Verdict::Allowed);
        assert!(matches!(
            l.check(HOST, ip("203.0.113.1"), &r, t),
            Verdict::Limited { .. }
        ));
        assert_eq!(l.check(HOST, ip("203.0.113.2"), &r, t), Verdict::Allowed);
        assert_eq!(
            l.check("b.example.com", ip("203.0.113.1"), &r, t),
            Verdict::Allowed
        );
    }

    #[test]
    fn an_ipv6_network_shares_one_bucket_and_mapped_v4_matches_v4() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let r = rate(1, 1);
        assert_eq!(
            l.check(HOST, ip("2001:db8:1:2::1"), &r, t),
            Verdict::Allowed
        );
        assert!(matches!(
            l.check(HOST, ip("2001:db8:1:2:ffff::9"), &r, t),
            Verdict::Limited { .. }
        ));
        assert_eq!(
            l.check(HOST, ip("2001:db8:1:3::1"), &r, t),
            Verdict::Allowed
        );
        assert_eq!(l.check(HOST, ip("203.0.113.7"), &r, t), Verdict::Allowed);
        assert!(matches!(
            l.check(HOST, ip("::ffff:203.0.113.7"), &r, t),
            Verdict::Limited { .. }
        ));
    }

    #[test]
    fn a_new_limit_applies_at_once() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let c = ip("203.0.113.1");
        for _ in 0..5 {
            assert_eq!(l.check(HOST, c, &rate(1, 5), t), Verdict::Allowed);
        }
        assert!(matches!(
            l.check(HOST, c, &rate(1, 5), t),
            Verdict::Limited { .. }
        ));
        // Raising the burst does not hand out tokens by itself, but a lower burst clamps.
        let later = t + Duration::from_secs(10);
        assert_eq!(l.check(HOST, c, &rate(1, 1), later), Verdict::Allowed);
        assert!(matches!(
            l.check(HOST, c, &rate(1, 1), later),
            Verdict::Limited { .. }
        ));
    }

    #[test]
    fn refilled_and_idle_buckets_are_evicted() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let r = rate(10, 10);
        for i in 0..50u8 {
            l.check(HOST, ip(&format!("203.0.113.{i}")), &r, t);
        }
        assert_eq!(l.tracked(), 50);
        // One second refills a one-token deficit at 10 per second; the sweep then runs.
        let later = t + SWEEP_EVERY + Duration::from_secs(1);
        l.check(HOST, ip("198.51.100.1"), &r, later);
        assert_eq!(l.tracked(), 1, "only the newest bucket is left");
        // A bucket that is still empty survives the sweep until it has refilled.
        let slow = rate(1, 100_000);
        let busy = ip("192.0.2.1");
        for _ in 0..100_000 {
            l.check(HOST, busy, &slow, later);
        }
        let sweep = later + SWEEP_EVERY + Duration::from_secs(1);
        l.check(HOST, ip("198.51.100.2"), &slow, sweep);
        assert!(l.tracked() >= 2);
        // Not seen for over an hour: gone although it needs 100000 s to refill.
        let much_later = later + IDLE_MAX + SWEEP_EVERY + Duration::from_secs(1);
        l.check(HOST, ip("198.51.100.3"), &slow, much_later);
        assert_eq!(l.tracked(), 1);
    }

    #[test]
    fn the_table_never_grows_past_its_cap_and_keeps_counting_known_clients() {
        let l = RateLimiter::new(3);
        let t = Instant::now();
        let r = rate(1, 1);
        for i in 1..=3u8 {
            assert_eq!(
                l.check(HOST, ip(&format!("203.0.113.{i}")), &r, t),
                Verdict::Allowed
            );
        }
        assert_eq!(l.tracked(), 3);
        // A fourth address is not tracked (and so not limited), the table stays at 3.
        for _ in 0..5 {
            assert_eq!(l.check(HOST, ip("203.0.113.99"), &r, t), Verdict::Allowed);
        }
        assert_eq!(l.tracked(), 3);
        // The counted clients are still limited.
        assert!(matches!(
            l.check(HOST, ip("203.0.113.1"), &r, t),
            Verdict::Limited { .. }
        ));
    }

    #[test]
    fn an_invalid_limit_never_panics() {
        let l = RateLimiter::default();
        let t = Instant::now();
        assert_eq!(
            l.check(HOST, ip("203.0.113.1"), &rate(0, 0), t),
            Verdict::Allowed
        );
        assert_eq!(l.tracked(), 0);
    }
}
