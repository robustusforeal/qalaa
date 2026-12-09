//! When a backup is due and which old backups to delete. Pure functions over unix
//! seconds (UTC), so the logic is tested without a clock or a database.

use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frequency {
    Hourly,
    Daily,
}

impl Frequency {
    pub fn as_str(self) -> &'static str {
        match self {
            Frequency::Hourly => "hourly",
            Frequency::Daily => "daily",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "hourly" => Some(Frequency::Hourly),
            "daily" => Some(Frequency::Daily),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    pub frequency: Frequency,
    /// Used by `Daily` only.
    pub hour: u8,
    pub minute: u8,
}

impl Schedule {
    pub fn new(frequency: Frequency, hour: u8, minute: u8) -> Result<Self, &'static str> {
        if hour > 23 || minute > 59 {
            return Err("backups.invalid.time");
        }
        Ok(Self {
            frequency,
            hour,
            minute,
        })
    }

    /// The first run strictly after `after`, on the schedule's grid.
    pub fn next_after(&self, after: i64) -> i64 {
        let (step, offset) = match self.frequency {
            Frequency::Hourly => (3600, i64::from(self.minute) * 60),
            Frequency::Daily => (
                86_400,
                i64::from(self.hour) * 3600 + i64::from(self.minute) * 60,
            ),
        };
        (after - offset).div_euclid(step) * step + step + offset
    }
}

/// The next drill, `days` after the last one was planned.
pub fn next_drill_after(now: i64, days: u32) -> i64 {
    now + i64::from(days) * 86_400
}

pub fn is_due(next_run_at: i64, now: i64, enabled: bool) -> bool {
    enabled && next_run_at <= now
}

/// A finished backup, as far as retention cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finished {
    pub id: Uuid,
    pub finished_at: i64,
    pub succeeded: bool,
}

/// What retention removes once a new backup has succeeded: successful backups beyond the
/// newest `keep` (their objects must be deleted), and failed records older than the
/// oldest kept success (they have no object). Nothing is chosen when there is no success.
pub fn retention_victims(all: &[Finished], keep: usize) -> Vec<Uuid> {
    let mut ok: Vec<&Finished> = all.iter().filter(|f| f.succeeded).collect();
    ok.sort_by_key(|f| std::cmp::Reverse(f.finished_at));
    let Some(oldest_kept) = ok.get(keep.max(1) - 1).map(|f| f.finished_at) else {
        return Vec::new();
    };
    let mut out: Vec<Uuid> = ok.iter().skip(keep.max(1)).map(|f| f.id).collect();
    out.extend(
        all.iter()
            .filter(|f| !f.succeeded && f.finished_at < oldest_kept)
            .map(|f| f.id),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-01-01T00:00:00Z
    const T0: i64 = 1_767_225_600;

    #[test]
    fn daily_runs_at_the_chosen_utc_time() {
        let s = Schedule::new(Frequency::Daily, 3, 30).unwrap();
        assert_eq!(s.next_after(T0), T0 + 3 * 3600 + 30 * 60);
        // exactly on the slot: the next one is a day later, never the same instant
        let slot = T0 + 3 * 3600 + 30 * 60;
        assert_eq!(s.next_after(slot), slot + 86_400);
        assert_eq!(s.next_after(slot - 1), slot);
        assert_eq!(s.next_after(slot + 1), slot + 86_400);
    }

    #[test]
    fn hourly_runs_at_the_chosen_minute() {
        let s = Schedule::new(Frequency::Hourly, 0, 15).unwrap();
        assert_eq!(s.next_after(T0), T0 + 15 * 60);
        assert_eq!(s.next_after(T0 + 15 * 60), T0 + 3600 + 15 * 60);
        assert_eq!(s.next_after(T0 + 20 * 60), T0 + 3600 + 15 * 60);
    }

    #[test]
    fn a_long_outage_runs_once_then_returns_to_the_grid() {
        let s = Schedule::new(Frequency::Daily, 2, 0).unwrap();
        let after_outage = T0 + 10 * 86_400 + 5 * 3600;
        let next = s.next_after(after_outage);
        assert!(next > after_outage && next - after_outage <= 86_400);
        assert_eq!((next - T0) % 86_400, 2 * 3600);
    }

    #[test]
    fn invalid_times_are_refused() {
        assert!(Schedule::new(Frequency::Daily, 24, 0).is_err());
        assert!(Schedule::new(Frequency::Daily, 0, 60).is_err());
    }

    #[test]
    fn due_needs_enabled_and_a_reached_time() {
        assert!(is_due(100, 100, true));
        assert!(!is_due(101, 100, true));
        assert!(!is_due(0, 100, false));
    }

    #[test]
    fn drill_is_planned_in_whole_days() {
        assert_eq!(next_drill_after(T0, 7), T0 + 7 * 86_400);
    }

    fn f(n: u128, at: i64, ok: bool) -> Finished {
        Finished {
            id: Uuid::from_u128(n),
            finished_at: at,
            succeeded: ok,
        }
    }

    #[test]
    fn retention_keeps_the_newest_successes_and_drops_the_rest() {
        let all = [
            f(1, 10, true),
            f(2, 20, true),
            f(3, 30, true),
            f(4, 40, true),
        ];
        let mut v = retention_victims(&all, 2);
        v.sort();
        assert_eq!(v, vec![Uuid::from_u128(1), Uuid::from_u128(2)]);
    }

    #[test]
    fn failures_do_not_count_toward_the_kept_number() {
        let all = [
            f(1, 10, true),
            f(2, 20, false),
            f(3, 30, false),
            f(4, 40, true),
        ];
        let v = retention_victims(&all, 2);
        // both successes are kept; the failures are newer than the oldest kept one
        assert!(v.is_empty());
        let old_failure = [f(1, 5, false), f(2, 10, true), f(3, 40, true)];
        assert_eq!(retention_victims(&old_failure, 2), vec![Uuid::from_u128(1)]);
    }

    #[test]
    fn with_no_success_nothing_is_removed() {
        assert!(retention_victims(&[f(1, 10, false)], 3).is_empty());
        assert!(retention_victims(&[], 3).is_empty());
    }

    #[test]
    fn keep_is_at_least_one() {
        let all = [f(1, 10, true), f(2, 20, true)];
        assert_eq!(retention_victims(&all, 0), vec![Uuid::from_u128(1)]);
    }
}
