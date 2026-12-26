//! In-memory sliding-window limiter for guessable attempts. One panel process, so memory
//! is enough; it fails closed (a blocked key stays blocked until attempts age out).
//!
//! Callers reserve an attempt with `try_acquire` BEFORE checking the secret, so a burst
//! of parallel guesses cannot all pass a check-then-record gap. A verified success gives
//! the slot back with `refund` or wipes the key with `clear`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const MAX_KEYS: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acquire {
    Allowed,
    /// `first` is true only for the first refusal of a blocked window, so callers can
    /// audit the event once instead of once per request.
    Blocked {
        first: bool,
    },
}

/// One IPv6 client usually holds a whole /64, so a key that is an address (bare or after a
/// `name:` prefix) is counted by that prefix. IPv4-mapped addresses count as IPv4.
pub fn bucket(key: &str) -> Cow<'_, str> {
    let (prefix, addr) = match key.parse::<IpAddr>() {
        Ok(ip) => (None, ip),
        Err(_) => match key.split_once(':').map(|(p, a)| (p, a.parse::<IpAddr>())) {
            Some((p, Ok(ip))) => (Some(p), ip),
            _ => return Cow::Borrowed(key),
        },
    };
    let addr = match addr.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (!0u128 << 64))),
        v4 => v4,
    };
    Cow::Owned(match prefix {
        Some(p) => format!("{p}:{addr}"),
        None => addr.to_string(),
    })
}

#[derive(Default)]
struct Entry {
    hits: Vec<Instant>,
    announced: bool,
}

pub struct FailureLimiter {
    max_attempts: usize,
    window: Duration,
    entries: Mutex<HashMap<String, Entry>>,
}

impl FailureLimiter {
    pub fn new(max_attempts: usize, window: Duration) -> Self {
        Self {
            max_attempts,
            window,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn prune(&self, e: &mut Entry, now: Instant) {
        e.hits
            .retain(|t| now.saturating_duration_since(*t) < self.window);
        if e.hits.len() < self.max_attempts {
            e.announced = false;
        }
    }

    /// Read-only check, for cheap early refusal. Never a substitute for `try_acquire`.
    pub fn is_blocked(&self, key: &str, now: Instant) -> bool {
        let key = &*bucket(key);
        let mut m = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        m.get_mut(key).is_some_and(|e| {
            self.prune(e, now);
            e.hits.len() >= self.max_attempts
        })
    }

    /// Checks the limit and counts the attempt under one lock.
    pub fn try_acquire(&self, key: &str, now: Instant) -> Acquire {
        let key = &*bucket(key);
        let mut m = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() >= MAX_KEYS && !m.contains_key(key) {
            m.retain(|_, e| {
                self.prune(e, now);
                !e.hits.is_empty()
            });
            // Still full: drop the key with the fewest attempts (the oldest of those), so a
            // flood pushes out its own keys before anyone who is close to being blocked.
            if m.len() >= MAX_KEYS
                && let Some(victim) = m
                    .iter()
                    .min_by_key(|(_, e)| (e.hits.len(), e.hits.last().copied()))
                    .map(|(k, _)| k.clone())
            {
                m.remove(&victim);
            }
        }
        let e = m.entry(key.to_owned()).or_default();
        self.prune(e, now);
        if e.hits.len() >= self.max_attempts {
            let first = !e.announced;
            e.announced = true;
            return Acquire::Blocked { first };
        }
        e.hits.push(now);
        Acquire::Allowed
    }

    /// Gives back one reserved slot after a verified success.
    pub fn refund(&self, key: &str) {
        let key = &*bucket(key);
        let mut m = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = m.get_mut(key) {
            e.hits.pop();
            if e.hits.is_empty() {
                m.remove(key);
            }
        }
    }

    pub fn clear(&self, key: &str) {
        let key = &*bucket(key);
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn blocks_after_max_attempts_and_recovers_after_window() {
        let l = FailureLimiter::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        for _ in 0..3 {
            assert_eq!(l.try_acquire("a", t0), Acquire::Allowed);
        }
        assert!(l.is_blocked("a", t0));
        assert_eq!(l.try_acquire("a", t0), Acquire::Blocked { first: true });
        assert_eq!(l.try_acquire("a", t0), Acquire::Blocked { first: false });
        assert!(!l.is_blocked("b", t0), "other keys are unaffected");
        let later = t0 + Duration::from_secs(61);
        assert_eq!(l.try_acquire("a", later), Acquire::Allowed);
    }

    #[test]
    fn clear_and_refund_give_slots_back() {
        let l = FailureLimiter::new(1, Duration::from_secs(60));
        let t = Instant::now();
        assert_eq!(l.try_acquire("a", t), Acquire::Allowed);
        assert!(l.is_blocked("a", t));
        l.refund("a");
        assert!(!l.is_blocked("a", t));
        assert_eq!(l.try_acquire("a", t), Acquire::Allowed);
        l.clear("a");
        assert!(!l.is_blocked("a", t));
    }

    #[test]
    fn ipv6_counts_by_its_64_and_mapped_addresses_as_ipv4() {
        let l = FailureLimiter::new(1, Duration::from_secs(60));
        let t = Instant::now();
        for (first, same) in [
            ("ip:2001:db8:1:2::1", "ip:2001:db8:1:2:ffff::9"),
            ("2001:db8:5:6::1", "2001:db8:5:6::2"),
            ("ip:203.0.113.7", "ip:::ffff:203.0.113.7"),
        ] {
            assert_eq!(l.try_acquire(first, t), Acquire::Allowed);
            assert!(l.is_blocked(same, t), "{same}");
        }
        assert!(!l.is_blocked("ip:2001:db8:1:3::1", t), "another /64");
        assert!(!l.is_blocked("ip:203.0.113.8", t));
    }

    #[test]
    fn a_full_map_still_counts_new_keys_and_keeps_blocked_ones() {
        let l = FailureLimiter::new(2, Duration::from_secs(60));
        let t = Instant::now();
        l.try_acquire("victim", t);
        l.try_acquire("victim", t);
        for i in 0..MAX_KEYS {
            l.try_acquire(&format!("k{i}"), t);
        }
        assert_eq!(l.try_acquire("new", t), Acquire::Allowed);
        assert_eq!(l.try_acquire("new", t), Acquire::Allowed);
        assert!(l.is_blocked("new", t), "a new key is counted");
        assert!(l.is_blocked("victim", t));
        assert!(l.entries.lock().unwrap().len() <= MAX_KEYS);
    }

    #[test]
    fn concurrent_attempts_never_exceed_the_limit() {
        let limit = 5;
        let l = Arc::new(FailureLimiter::new(limit, Duration::from_secs(60)));
        let now = Instant::now();
        let handles: Vec<_> = (0..200)
            .map(|_| {
                let l = Arc::clone(&l);
                std::thread::spawn(move || l.try_acquire("victim", now) == Acquire::Allowed)
            })
            .collect();
        let passed = handles
            .into_iter()
            .map(|h| h.join().expect("worker panicked"))
            .filter(|ok| *ok)
            .count();
        assert_eq!(passed, limit);
    }
}
