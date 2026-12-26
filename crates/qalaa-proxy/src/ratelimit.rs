//! Per-domain request rate limit: one token bucket per (domain, client address).
//!
//! Memory is bounded two ways. A bucket not used for `IDLE_MAX` is dropped by a periodic
//! sweep (by then it has long refilled, and no stored deadline can go stale when an owner
//! changes the rate), and the table never holds more than `max` buckets: past that, a new
//! address takes the place of the least recently used of a small sample, so the limit
//! keeps counting under a flood of addresses instead of switching off.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use qalaa_core::proxy::config::{MAX_RATE_BURST, RateLimit};

/// Most buckets kept at once.
pub const MAX_TRACKED: usize = 100_000;
/// A bucket not touched for this long is dropped. It is the longest any supported limit
/// takes to refill (the largest burst at the slowest rate), so dropping a bucket never
/// hands out more tokens than it would have regained.
const IDLE_MAX: Duration = Duration::from_secs(MAX_RATE_BURST as u64);
/// The table is swept for idle buckets at most this often.
const SWEEP_EVERY: Duration = Duration::from_secs(30);
/// How many buckets are looked at to pick the one to replace when the table is full.
const EVICT_SAMPLE: usize = 64;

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
                .retain(|_, b| now.saturating_duration_since(b.last) < IDLE_MAX);
            st.last_sweep = now;
        }
        let key = (host.to_owned(), client_key(ip));
        if st.buckets.len() >= self.max && !st.buckets.contains_key(&key) {
            let oldest = st
                .buckets
                .iter()
                .take(EVICT_SAMPLE)
                .min_by_key(|(_, b)| b.last)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                st.buckets.remove(&k);
            }
        }
        let b = st.buckets.entry(key).or_insert(Bucket {
            tokens: cap,
            last: now,
        });
        // Callers read the clock before taking the lock, so `now` can be older than the
        // last request seen: time never runs backwards for a bucket.
        let now = now.max(b.last);
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * rps).min(cap);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Verdict::Allowed
        } else {
            // A token needs 1/rps seconds and rps >= 1, so this is 1 second.
            let wait = ((1.0 - b.tokens) / rps).ceil().max(1.0);
            Verdict::Limited {
                retry_after_secs: wait as u64,
            }
        }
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
    fn idle_buckets_are_evicted_and_active_ones_kept() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let r = rate(10, 10);
        for i in 0..50u8 {
            l.check(HOST, ip(&format!("203.0.113.{i}")), &r, t);
        }
        assert_eq!(l.tracked(), 50);
        // Used again just before the sweep: kept. The other 49 are idle for IDLE_MAX.
        let almost = t + IDLE_MAX - Duration::from_secs(1);
        l.check(HOST, ip("203.0.113.0"), &r, almost);
        let sweep = t + IDLE_MAX + SWEEP_EVERY;
        l.check(HOST, ip("198.51.100.1"), &r, sweep);
        assert_eq!(l.tracked(), 2, "the busy one and the newest");
    }

    #[test]
    fn a_full_table_replaces_old_buckets_and_still_counts_new_addresses() {
        let l = RateLimiter::new(3);
        let t = Instant::now();
        let r = rate(1, 1);
        for i in 1..=3u8 {
            assert_eq!(
                l.check(HOST, ip(&format!("203.0.113.{i}")), &r, t),
                Verdict::Allowed
            );
        }
        // A fourth address takes a slot (the table stays at 3) and is limited like the rest.
        assert_eq!(l.check(HOST, ip("203.0.113.99"), &r, t), Verdict::Allowed);
        assert_eq!(l.tracked(), 3);
        assert!(matches!(
            l.check(HOST, ip("203.0.113.99"), &r, t),
            Verdict::Limited { .. }
        ));
    }

    #[test]
    fn a_rate_change_never_gives_back_a_full_burst_through_a_sweep() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let c = ip("203.0.113.1");
        // Drained at a fast rate, which would have refilled in 10 seconds.
        let fast = rate(10_000, 100_000);
        for _ in 0..100_000 {
            l.check(HOST, c, &fast, t);
        }
        // The owner slows the domain down; another client triggers a sweep 31 s later.
        let slow = rate(1, 100_000);
        let later = t + SWEEP_EVERY + Duration::from_secs(1);
        l.check(HOST, ip("203.0.113.2"), &slow, later);
        // Only the 31 tokens that the new rate refilled are available, not a full burst.
        let mut passed = 0;
        while l.check(HOST, c, &slow, later) == Verdict::Allowed {
            passed += 1;
            assert!(passed <= 40, "a full burst came back");
        }
        assert!((30..=32).contains(&passed), "{passed}");
    }

    #[test]
    fn an_idle_bucket_is_not_dropped_before_the_slowest_limit_could_refill() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let c = ip("203.0.113.1");
        let slow = rate(1, 100_000);
        for _ in 0..100_000 {
            l.check(HOST, c, &slow, t);
        }
        // 630 s later another client triggers a sweep: only 630 tokens are back.
        let later = t + Duration::from_secs(630);
        l.check(HOST, ip("203.0.113.2"), &slow, later);
        let mut passed = 0;
        while l.check(HOST, c, &slow, later) == Verdict::Allowed {
            passed += 1;
            assert!(passed <= 700, "a full burst came back");
        }
        assert!((629..=631).contains(&passed), "{passed}");
    }

    #[test]
    fn a_request_with_an_older_clock_reading_gets_no_extra_tokens() {
        let l = RateLimiter::default();
        let t = Instant::now();
        let c = ip("203.0.113.1");
        let r = rate(1, 1);
        let later = t + Duration::from_secs(10);
        assert_eq!(l.check(HOST, c, &r, later), Verdict::Allowed);
        // A delayed request that read the clock before `later` must not move time back...
        assert!(matches!(l.check(HOST, c, &r, t), Verdict::Limited { .. }));
        // ...so one second after `later` gives exactly one token, not two.
        let next = later + Duration::from_secs(1);
        assert_eq!(l.check(HOST, c, &r, next), Verdict::Allowed);
        assert!(matches!(
            l.check(HOST, c, &r, next),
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
