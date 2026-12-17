//! A small, validated five-field cron parser and the next run time. Pure functions over
//! unix seconds, so every case is a plain test. No dependency: the grammar is the
//! common subset (`*`, numbers, ranges, lists, `/step`), and a bad expression is refused
//! instead of guessed.
//!
//! Day matching follows the usual rule: when both the day-of-month and the day-of-week
//! field are restricted, a day matches if either one does.
//!
//! shortcut: the time zone is `UTC` or a fixed offset such as `+03:30`, so there is no
//! daylight saving change. Upgrade to named zones if a zone database is added.

/// The error is an i18n key.
pub const INVALID: &str = "jobs.invalid.cron";
pub const INVALID_ZONE: &str = "jobs.invalid.timezone";

/// Years the search looks ahead before an expression such as `0 0 31 2 *` is called
/// unsatisfiable.
const HORIZON_DAYS: i64 = 366 * 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: u64,
    hours: u32,
    /// Bits 1..=31.
    dom: u32,
    /// Bits 1..=12.
    months: u16,
    /// Bits 0..=6, Sunday is 0.
    dow: u8,
    dom_star: bool,
    dow_star: bool,
}

fn parse_num(s: &str, lo: u32, hi: u32) -> Result<u32, &'static str> {
    if s.is_empty() || s.len() > 2 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(INVALID);
    }
    s.parse::<u32>()
        .ok()
        .filter(|n| (lo..=hi).contains(n))
        .ok_or(INVALID)
}

/// One field as a bit set (bit n is value n). `hi` may be 7 for the day of week, where 7
/// means Sunday and is folded onto 0 by the caller.
fn field(s: &str, lo: u32, hi: u32) -> Result<(u64, bool), &'static str> {
    if s.is_empty() {
        return Err(INVALID);
    }
    let mut bits = 0u64;
    for item in s.split(',') {
        let (range, step) = match item.split_once('/') {
            Some((r, st)) => (r, Some(parse_num(st, 1, hi)?)),
            None => (item, None),
        };
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range.split_once('-') {
            let (a, b) = (parse_num(a, lo, hi)?, parse_num(b, lo, hi)?);
            if a > b {
                return Err(INVALID);
            }
            (a, b)
        } else {
            let n = parse_num(range, lo, hi)?;
            // `5/10` has no clear meaning, so a step needs `*` or a range.
            if step.is_some() {
                return Err(INVALID);
            }
            (n, n)
        };
        let step = step.unwrap_or(1);
        let mut v = a;
        while v <= b {
            bits |= 1u64 << v;
            v += step;
        }
    }
    // Only a bare `*` leaves the field unrestricted: `*/2` is a real filter.
    Ok((bits, s == "*"))
}

impl Cron {
    /// Five fields: minute, hour, day of month, month, day of week. Names are not accepted.
    pub fn parse(expr: &str) -> Result<Self, &'static str> {
        if expr.len() > 100 {
            return Err(INVALID);
        }
        let parts: Vec<&str> = expr.split_whitespace().collect();
        let [min, hour, dom, month, dow] = parts[..] else {
            return Err(INVALID);
        };
        let (minutes, _) = field(min, 0, 59)?;
        let (hours, _) = field(hour, 0, 23)?;
        let (dom_bits, dom_star) = field(dom, 1, 31)?;
        let (months, _) = field(month, 1, 12)?;
        let (dow_bits, dow_star) = field(dow, 0, 7)?;
        // 7 is Sunday too.
        let dow_bits = (dow_bits | (dow_bits >> 7)) & 0x7f;
        Ok(Self {
            minutes,
            hours: u32::try_from(hours).map_err(|_| INVALID)?,
            dom: u32::try_from(dom_bits).map_err(|_| INVALID)?,
            months: u16::try_from(months).map_err(|_| INVALID)?,
            dow: u8::try_from(dow_bits).map_err(|_| INVALID)?,
            dom_star,
            dow_star,
        })
    }

    fn day_matches(&self, month: u32, dom: u32, dow: u32) -> bool {
        if self.months & (1 << month) == 0 {
            return false;
        }
        let dom_ok = self.dom & (1 << dom) != 0;
        let dow_ok = self.dow & (1 << dow) != 0;
        match (self.dom_star, self.dow_star) {
            (true, true) => true,
            (true, false) => dow_ok,
            (false, true) => dom_ok,
            (false, false) => dom_ok || dow_ok,
        }
    }

    /// The first minute of the day at or after `from` (minute of day) that the hour and
    /// minute fields allow.
    fn minute_of_day_from(&self, from: u32) -> Option<u32> {
        (from..1440)
            .find(|m| self.hours & (1 << (m / 60)) != 0 && self.minutes & (1 << (m % 60)) != 0)
    }

    /// The first run strictly after `after`, in the same clock as `after` (seconds of a
    /// wall clock that is already shifted by the zone offset). `None` when the expression
    /// never matches inside the horizon.
    pub fn next_after(&self, after: i64) -> Option<i64> {
        let start = after.div_euclid(60) * 60 + 60;
        let first_day = start.div_euclid(86_400);
        let first_minute = u32::try_from(start.rem_euclid(86_400) / 60).ok()?;
        for day in first_day..first_day + HORIZON_DAYS {
            // Only the first day starts partway through.
            let from = if day == first_day { first_minute } else { 0 };
            let (_, month, dom) = civil_from_days(day);
            let dow = u32::try_from((day + 4).rem_euclid(7)).ok()?;
            if self.day_matches(month, dom, dow)
                && let Some(m) = self.minute_of_day_from(from)
            {
                return Some(day * 86_400 + i64::from(m) * 60);
            }
        }
        None
    }
}

/// Days since 1970-01-01 to (year, month, day). Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// (year, month, day) to days since 1970-01-01. The inverse of `civil_from_days`.
pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A fixed offset from UTC, in seconds east.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zone(i32);

impl Zone {
    pub const UTC: Zone = Zone(0);

    /// `UTC`, or `+HH:MM` / `-HH:MM` with the hour up to 14 and the minute 00 to 59.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        if s == "UTC" {
            return Ok(Zone::UTC);
        }
        let b = s.as_bytes();
        let ok = b.len() == 6
            && (b[0] == b'+' || b[0] == b'-')
            && b[3] == b':'
            && [1, 2, 4, 5].iter().all(|&i| b[i].is_ascii_digit());
        if !ok {
            return Err(INVALID_ZONE);
        }
        let h: i32 = s[1..3].parse().map_err(|_| INVALID_ZONE)?;
        let m: i32 = s[4..6].parse().map_err(|_| INVALID_ZONE)?;
        if h > 14 || m > 59 {
            return Err(INVALID_ZONE);
        }
        let secs = h * 3600 + m * 60;
        Ok(Zone(if b[0] == b'-' { -secs } else { secs }))
    }

    pub fn offset_secs(self) -> i64 {
        i64::from(self.0)
    }
}

/// The next run in unix seconds (UTC), strictly after `after_utc`.
pub fn next_run(cron: &Cron, zone: Zone, after_utc: i64) -> Option<i64> {
    cron.next_after(after_utc + zone.offset_secs())
        .map(|local| local - zone.offset_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-01-01T00:00:00Z, a Thursday.
    const T0: i64 = 1_767_225_600;

    fn c(s: &str) -> Cron {
        Cron::parse(s).unwrap()
    }

    #[test]
    fn every_minute_is_the_next_whole_minute() {
        assert_eq!(c("* * * * *").next_after(T0), Some(T0 + 60));
        assert_eq!(c("* * * * *").next_after(T0 + 59), Some(T0 + 60));
        assert_eq!(c("* * * * *").next_after(T0 + 60), Some(T0 + 120));
    }

    #[test]
    fn steps_and_lists_and_ranges() {
        assert_eq!(c("*/15 * * * *").next_after(T0), Some(T0 + 15 * 60));
        assert_eq!(c("5,10 1 * * *").next_after(T0), Some(T0 + 3600 + 5 * 60));
        assert_eq!(
            c("5,10 1 * * *").next_after(T0 + 3600 + 5 * 60),
            Some(T0 + 3600 + 10 * 60)
        );
        assert_eq!(c("0 9-17/4 * * *").next_after(T0), Some(T0 + 9 * 3600));
        assert_eq!(
            c("0 9-17/4 * * *").next_after(T0 + 9 * 3600),
            Some(T0 + 13 * 3600)
        );
    }

    #[test]
    fn the_same_instant_is_never_returned() {
        let at = T0 + 3 * 3600 + 30 * 60;
        assert_eq!(c("30 3 * * *").next_after(at - 1), Some(at));
        assert_eq!(c("30 3 * * *").next_after(at), Some(at + 86_400));
    }

    #[test]
    fn day_of_week_zero_and_seven_are_sunday() {
        // 2026-01-04 is the first Sunday.
        let sunday = T0 + 3 * 86_400;
        assert_eq!(c("0 0 * * 0").next_after(T0), Some(sunday));
        assert_eq!(c("0 0 * * 7").next_after(T0), Some(sunday));
        assert_eq!(c("0 0 * * 1-5").next_after(T0), Some(T0 + 86_400));
    }

    #[test]
    fn a_restricted_day_of_month_and_week_match_on_either() {
        // The 15th (a Thursday in 2026-01) or any Sunday: the first Sunday comes first.
        assert_eq!(
            c("0 0 15 * 0").next_after(T0),
            Some(T0 + 3 * 86_400),
            "sunday before the 15th"
        );
        // Only the day of month restricted: the 15th.
        assert_eq!(c("0 0 15 * *").next_after(T0), Some(T0 + 14 * 86_400));
    }

    #[test]
    fn a_step_in_a_day_field_is_a_real_filter() {
        // Odd days of the month: 2026-01-01 matches, so the next run after it is the 3rd.
        assert_eq!(c("0 0 */2 * *").next_after(T0), Some(T0 + 2 * 86_400));
        assert_eq!(
            c("0 0 */2 * *").next_after(T0 + 2 * 86_400),
            Some(T0 + 4 * 86_400)
        );
        // Even weekdays (Sun, Tue, Thu, Sat): after Thursday 00:00 the next is Saturday.
        assert_eq!(c("0 0 * * */2").next_after(T0), Some(T0 + 2 * 86_400));
        // Both restricted: either matches, so Friday (dow 5 not in */2) or an odd day.
        assert_eq!(c("0 0 */2 * 5").next_after(T0), Some(T0 + 86_400));
    }

    #[test]
    fn the_month_field_and_leap_days() {
        assert_eq!(c("0 0 1 6 *").next_after(T0), Some(T0 + 151 * 86_400));
        // 2028-02-29 is the next one after 2026-01-01.
        let leap = c("0 0 29 2 *").next_after(T0).unwrap();
        assert_eq!(civil_from_days(leap.div_euclid(86_400)), (2028, 2, 29));
    }

    #[test]
    fn an_impossible_date_never_runs() {
        assert_eq!(c("0 0 31 2 *").next_after(T0), None);
    }

    #[test]
    fn bad_expressions_are_refused() {
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 13 *",
            "* * * * 8",
            "5-1 * * * *",
            "*/0 * * * *",
            "5/10 * * * *",
            "a * * * *",
            "1,,2 * * * *",
            "-1 * * * *",
            "1- * * * *",
            "*/ * * * *",
            "@daily",
            "mon * * * *",
            "1.5 * * * *",
            "100 * * * *",
        ] {
            assert_eq!(Cron::parse(bad), Err(INVALID), "{bad:?}");
        }
        assert!(Cron::parse(&"1,".repeat(60)).is_err());
    }

    #[test]
    fn zones_are_utc_or_a_fixed_offset() {
        assert_eq!(Zone::parse("UTC"), Ok(Zone::UTC));
        assert_eq!(Zone::parse("+03:30").map(Zone::offset_secs), Ok(12_600));
        assert_eq!(Zone::parse("-05:00").map(Zone::offset_secs), Ok(-18_000));
        for bad in [
            "",
            "utc",
            "+3:00",
            "+15:00",
            "+03:60",
            "03:00",
            "Europe/Paris",
            "+03-00",
        ] {
            assert_eq!(Zone::parse(bad), Err(INVALID_ZONE), "{bad:?}");
        }
    }

    #[test]
    fn a_zone_shifts_the_wall_clock() {
        // 09:00 at +03:00 is 06:00 UTC.
        let z = Zone::parse("+03:00").unwrap();
        assert_eq!(next_run(&c("0 9 * * *"), z, T0), Some(T0 + 6 * 3600));
        // At -02:00 the clock reads 22:00 when it is 00:00 UTC, so 23:30 is 01:30 UTC.
        let z = Zone::parse("-02:00").unwrap();
        assert_eq!(next_run(&c("30 23 * * *"), z, T0), Some(T0 + 90 * 60));
    }

    #[test]
    fn dates_convert_both_ways() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(T0.div_euclid(86_400)), (2026, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        for d in [-800_000, -1, 0, 1, 20_454, 30_000, 2_000_000] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
    }
}

#[cfg(test)]
mod props {
    use proptest::prelude::*;

    use super::*;

    /// One field as text plus the set of values it must allow (bit n is value n), built
    /// without the parser so the two can disagree.
    fn field_spec(lo: u32, hi: u32) -> impl Strategy<Value = (String, u64)> {
        let bits = |from: u32, to: u32, step: u32| {
            (from..=to)
                .step_by(step as usize)
                .fold(0u64, |acc, v| acc | (1u64 << v))
        };
        let item = (0..5u8, lo..=hi, lo..=hi, 1..=hi).prop_map(move |(kind, x, y, s)| {
            let (a, b) = (x.min(y), x.max(y));
            match kind {
                0 => ("*".to_owned(), bits(lo, hi, 1)),
                1 => (x.to_string(), 1u64 << x),
                2 => (format!("{a}-{b}"), bits(a, b, 1)),
                3 => (format!("*/{s}"), bits(lo, hi, s)),
                _ => (format!("{a}-{b}/{s}"), bits(a, b, s)),
            }
        });
        // Two items at most keep the whole expression under the 100 byte limit.
        prop::collection::vec(item, 1..=2).prop_map(|items| {
            let text = items
                .iter()
                .map(|(t, _)| t.as_str())
                .collect::<Vec<_>>()
                .join(",");
            (text, items.iter().fold(0u64, |acc, (_, b)| acc | b))
        })
    }

    fn has(bits: u64, n: u32) -> bool {
        bits & (1u64 << n) != 0
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn next_after_is_later_aligned_and_matches_every_field(
            fields in (
                field_spec(0, 59),
                field_spec(0, 23),
                field_spec(1, 31),
                field_spec(1, 12),
                field_spec(0, 7),
            ),
            after in 0i64..4_102_444_800,
        ) {
            let (min, hour, dom, month, dow) = fields;
            let text = format!("{} {} {} {} {}", min.0, hour.0, dom.0, month.0, dow.0);
            let cron = Cron::parse(&text).unwrap();
            // Some expressions (the 31st of February) never run; then there is nothing to check.
            if let Some(at) = cron.next_after(after) {
                prop_assert!(at > after);
                prop_assert_eq!(at % 60, 0);
                let day = at.div_euclid(86_400);
                let secs = at.rem_euclid(86_400);
                let (_, m, d) = civil_from_days(day);
                // Sunday is 0 and 7 alike.
                let wd = u32::try_from((day + 4).rem_euclid(7)).unwrap();
                let dow_bits = (dow.1 | (dow.1 >> 7)) & 0x7f;
                prop_assert!(has(min.1, u32::try_from(secs % 3600 / 60).unwrap()));
                prop_assert!(has(hour.1, u32::try_from(secs / 3600).unwrap()));
                prop_assert!(has(month.1, m));
                let (dom_ok, dow_ok) = (has(dom.1, d), has(dow_bits, wd));
                let day_ok = match (dom.0 == "*", dow.0 == "*") {
                    (true, true) => true,
                    (true, false) => dow_ok,
                    (false, true) => dom_ok,
                    (false, false) => dom_ok || dow_ok,
                };
                prop_assert!(day_ok);
            }
        }

        #[test]
        fn parse_never_panics_on_arbitrary_text(text in ".*") {
            let _ = Cron::parse(&text);
        }

        #[test]
        fn parse_never_panics_on_cron_like_text(text in "[0-9*,/ -]{0,60}") {
            let _ = Cron::parse(&text);
        }
    }
}
