//! In-memory sliding-window limiter for failed attempts. One panel process, so memory
//! is enough; it fails closed (a blocked key stays blocked until failures age out).

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const MAX_KEYS: usize = 50_000;

pub struct FailureLimiter {
    max_failures: usize,
    window: Duration,
    failures: Mutex<HashMap<String, Vec<Instant>>>,
}

impl FailureLimiter {
    pub fn new(max_failures: usize, window: Duration) -> Self {
        Self {
            max_failures,
            window,
            failures: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_blocked(&self, key: &str, now: Instant) -> bool {
        let mut m = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        match m.get_mut(key) {
            Some(v) => {
                v.retain(|t| now.saturating_duration_since(*t) < self.window);
                v.len() >= self.max_failures
            }
            None => false,
        }
    }

    pub fn record_failure(&self, key: &str, now: Instant) {
        let mut m = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() >= MAX_KEYS && !m.contains_key(key) {
            let w = self.window;
            m.retain(|_, v| v.iter().any(|t| now.saturating_duration_since(*t) < w));
            if m.len() >= MAX_KEYS {
                return; // under a key-flood attack, keep existing counters intact
            }
        }
        m.entry(key.to_owned()).or_default().push(now);
    }

    pub fn clear(&self, key: &str) {
        self.failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_after_max_failures_and_recovers_after_window() {
        let l = FailureLimiter::new(3, Duration::from_secs(60));
        let t0 = Instant::now();
        for _ in 0..2 {
            l.record_failure("a", t0);
        }
        assert!(!l.is_blocked("a", t0));
        l.record_failure("a", t0);
        assert!(l.is_blocked("a", t0), "third failure triggers the limit");
        assert!(!l.is_blocked("b", t0), "other keys are unaffected");
        assert!(!l.is_blocked("a", t0 + Duration::from_secs(61)));
    }

    #[test]
    fn clear_resets_a_key() {
        let l = FailureLimiter::new(1, Duration::from_secs(60));
        let t = Instant::now();
        l.record_failure("a", t);
        assert!(l.is_blocked("a", t));
        l.clear("a");
        assert!(!l.is_blocked("a", t));
    }
}
