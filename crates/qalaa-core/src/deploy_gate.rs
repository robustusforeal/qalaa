//! Rules for deploys that must not depend on one person's click: a second user approves a
//! deploy before it goes live, and freeze windows refuse deploys at set times. This file is
//! the pure part (the decision and the checks on the form), so each rule is tested without a
//! database or the clock. All times are UTC. Errors are i18n keys.

/// Every i18n key a validator in this module can return. A test checks each one exists.
pub const ERROR_KEYS: &[&str] = &["gate.invalid.hours", "gate.invalid.window"];

pub const APPROVAL_HOURS_DEFAULT: u32 = 24;
pub const APPROVAL_HOURS_MAX: u32 = 168;
const DAY_MINUTES: u16 = 1440;

/// The deploy rules of one app. Everything is off by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub require_approval: bool,
    /// How long a request waits for its approval.
    pub approval_hours: u32,
    /// Bit 0 is Monday, bit 6 is Sunday. Zero means no freeze window.
    pub freeze_days: u8,
    /// Minutes since midnight UTC. The window is `start <= minute < end` on each chosen day,
    /// so it never crosses midnight (`24:00` as the end means the end of the day).
    pub freeze_start: u16,
    pub freeze_end: u16,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            require_approval: false,
            approval_hours: APPROVAL_HOURS_DEFAULT,
            freeze_days: 0,
            freeze_start: 0,
            freeze_end: 0,
        }
    }
}

/// Whether `now` (unix seconds) falls inside the freeze window.
pub fn frozen(p: &Policy, now: i64) -> bool {
    if p.freeze_days == 0 {
        return false;
    }
    let days = now.div_euclid(86_400);
    // 1970-01-01 was a Thursday, which is 3 when Monday is 0.
    let weekday = (days + 3).rem_euclid(7);
    let minute = now.rem_euclid(86_400) / 60;
    p.freeze_days & (1 << weekday) != 0
        && minute >= i64::from(p.freeze_start)
        && minute < i64::from(p.freeze_end)
}

/// What a new deploy request does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// No rule applies: start it.
    Run,
    /// A freeze window applies and the Owner overrode it: start it, and audit the override.
    RunOverride,
    /// A freeze window applies and nobody may override it here.
    Frozen,
    /// A second user must approve first. The flag records an Owner's override of a freeze,
    /// so the approval can start it during the window.
    Approval { override_freeze: bool },
}

/// The freeze comes first, then the approval. Only the Owner may override a freeze, and
/// only by asking for it.
pub fn decide(p: &Policy, now: i64, owner: bool, override_asked: bool) -> Gate {
    let in_window = frozen(p, now);
    let overriding = in_window && owner && override_asked;
    if in_window && !overriding {
        return Gate::Frozen;
    }
    match (p.require_approval, overriding) {
        (true, o) => Gate::Approval { override_freeze: o },
        (false, true) => Gate::RunOverride,
        (false, false) => Gate::Run,
    }
}

/// The person who started a deploy cannot approve it. Anyone with deploy rights may refuse.
pub fn may_approve(requested_by: uuid::Uuid, approver: uuid::Uuid) -> bool {
    requested_by != approver
}

/// Hours a request waits for approval.
pub fn parse_hours(s: &str) -> Result<u32, &'static str> {
    s.trim()
        .parse::<u32>()
        .ok()
        .filter(|h| (1..=APPROVAL_HOURS_MAX).contains(h))
        .ok_or("gate.invalid.hours")
}

/// `HH:MM`, or `24:00` for the end of the day. Minutes since midnight.
fn parse_clock(s: &str) -> Option<u16> {
    let (h, m) = s.trim().split_once(':')?;
    let digits = |p: &str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit());
    if !digits(h) || !digits(m) {
        return None;
    }
    let minutes = h.parse::<u16>().ok()? * 60 + m.parse::<u16>().ok()?;
    let valid =
        (h.parse::<u16>().ok()? < 24 && m.parse::<u16>().ok()? < 60) || minutes == DAY_MINUTES;
    valid.then_some(minutes)
}

/// The freeze window from the form: seven day flags (Monday first) and two clock times.
/// With no day chosen the times are ignored and there is no window.
pub fn parse_window(
    days: [bool; 7],
    start: &str,
    end: &str,
) -> Result<(u8, u16, u16), &'static str> {
    let mask = days
        .iter()
        .enumerate()
        .fold(0u8, |m, (i, on)| if *on { m | (1 << i) } else { m });
    if mask == 0 {
        return Ok((0, 0, 0));
    }
    let (Some(s), Some(e)) = (parse_clock(start), parse_clock(end)) else {
        return Err("gate.invalid.window");
    };
    if s >= e || s >= DAY_MINUTES {
        return Err("gate.invalid.window");
    }
    Ok((mask, s, e))
}

/// `HH:MM` for the form, from minutes since midnight.
pub fn clock_text(minutes: u16) -> String {
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};
    use uuid::Uuid;

    /// 2026-12-18 is a Friday. 17:00 UTC that day.
    const FRI_17: i64 = 1_797_613_200;

    fn friday_evening() -> Policy {
        Policy {
            freeze_days: 1 << 4,
            freeze_start: 16 * 60,
            freeze_end: DAY_MINUTES,
            ..Policy::default()
        }
    }

    #[test]
    fn the_window_is_per_weekday_and_half_open() {
        let p = friday_evening();
        assert!(frozen(&p, FRI_17));
        assert!(
            frozen(&p, FRI_17 - 3600),
            "16:00 is the first frozen minute"
        );
        assert!(!frozen(&p, FRI_17 - 3601), "15:59 is not frozen");
        assert!(frozen(&p, FRI_17 + 7 * 3600 - 1), "23:59");
        assert!(!frozen(&p, FRI_17 + 7 * 3600), "Saturday 00:00");
        assert!(!frozen(&p, FRI_17 - 86_400), "Thursday at the same time");
        assert!(!frozen(&Policy::default(), FRI_17));
    }

    #[test]
    fn the_week_starts_on_monday() {
        // 2026-12-14 is a Monday, 2026-12-20 a Sunday.
        let monday_noon = FRI_17 - 4 * 86_400 - 5 * 3600;
        let all_day = |bit: u8| Policy {
            freeze_days: 1 << bit,
            freeze_start: 0,
            freeze_end: DAY_MINUTES,
            ..Policy::default()
        };
        assert!(frozen(&all_day(0), monday_noon));
        assert!(!frozen(&all_day(1), monday_noon));
        assert!(frozen(&all_day(6), monday_noon + 6 * 86_400));
    }

    #[test]
    fn a_freeze_refuses_unless_the_owner_overrides() {
        let p = friday_evening();
        assert_eq!(decide(&p, FRI_17, false, true), Gate::Frozen);
        assert_eq!(decide(&p, FRI_17, true, false), Gate::Frozen);
        assert_eq!(decide(&p, FRI_17, true, true), Gate::RunOverride);
        assert_eq!(decide(&p, FRI_17 - 86_400, false, false), Gate::Run);
    }

    #[test]
    fn approval_applies_after_the_freeze_and_remembers_an_override() {
        let p = Policy {
            require_approval: true,
            ..friday_evening()
        };
        assert_eq!(
            decide(&p, FRI_17 - 86_400, false, false),
            Gate::Approval {
                override_freeze: false
            }
        );
        assert_eq!(decide(&p, FRI_17, false, true), Gate::Frozen);
        assert_eq!(
            decide(&p, FRI_17, true, true),
            Gate::Approval {
                override_freeze: true
            }
        );
    }

    #[test]
    fn the_requester_cannot_approve() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert!(!may_approve(a, a));
        assert!(may_approve(a, b));
        // A deploy started by a build or a token-less actor has the nil id: anyone may approve.
        assert!(may_approve(Uuid::nil(), a));
    }

    #[test]
    fn hours_are_bounded() {
        assert_eq!(parse_hours(" 24 "), Ok(24));
        assert_eq!(parse_hours("168"), Ok(168));
        for bad in ["0", "169", "-1", "", "x", "1.5"] {
            assert_eq!(parse_hours(bad), Err("gate.invalid.hours"), "{bad}");
        }
    }

    #[test]
    fn the_window_form_is_checked() {
        let mut days = [false; 7];
        assert_eq!(
            parse_window(days, "junk", ""),
            Ok((0, 0, 0)),
            "no day, no window"
        );
        days[4] = true;
        assert_eq!(
            parse_window(days, "16:00", "24:00"),
            Ok((1 << 4, 960, 1440))
        );
        assert_eq!(
            parse_window(days, " 09:30 ", "10:00"),
            Ok((1 << 4, 570, 600))
        );
        for (s, e) in [
            ("16:00", "16:00"),
            ("17:00", "16:00"),
            ("24:00", "24:00"),
            ("25:00", "26:00"),
            ("9:00", "10:00"),
            ("09:60", "10:00"),
            ("09:00", "24:01"),
            ("", ""),
        ] {
            assert_eq!(
                parse_window(days, s, e),
                Err("gate.invalid.window"),
                "{s}-{e}"
            );
        }
        assert_eq!(clock_text(570), "09:30");
        assert_eq!(clock_text(1440), "24:00");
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
