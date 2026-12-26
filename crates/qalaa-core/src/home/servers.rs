//! The servers table on the home page: one row per server, built from stored samples and
//! backups only. Pure: `home_store::load_server_rows` gathers the rows, the web layer
//! draws them, and nothing here touches a database or a server.

use crate::i18n::Locale;

/// A bar turns amber above this share.
pub const WARN_PCT: f64 = 70.0;
/// A bar turns red above this share.
pub const CRIT_PCT: f64 = 90.0;
/// Rows on one page of the table.
pub const PAGE_SIZE: usize = 10;

#[derive(Debug, Clone, PartialEq)]
pub struct ServerRow {
    pub id: uuid::Uuid,
    pub name: String,
    /// The newest stored `server_up` sample, `None` when there is none.
    pub up: Option<bool>,
    pub cpu: Option<f64>,
    pub mem: Option<f64>,
    /// The fullest disk of the server.
    pub disk: Option<f64>,
    pub apps_total: usize,
    /// Apps whose newest stored health probe passed.
    pub apps_running: usize,
    /// Apps that have a stored health probe at all.
    pub apps_probed: usize,
    /// Unix time of the newest backup that succeeded on this server, `None` when never.
    pub last_backup: Option<i64>,
    /// A backup target of this server is switched on and its next run is in the past.
    pub backup_overdue: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Crit,
}

/// Colour step of one bar. Strictly above the limit, so 70 is still fine.
pub fn level(pct: f64) -> Level {
    if pct > CRIT_PCT {
        Level::Crit
    } else if pct > WARN_PCT {
        Level::Warn
    } else {
        Level::Ok
    }
}

/// Width of a bar in whole percent, kept inside 0 to 100.
pub fn bar_width(pct: f64) -> u32 {
    pct.clamp(0.0, 100.0).round() as u32
}

impl ServerRow {
    fn bars(&self) -> [Option<f64>; 3] {
        [self.cpu, self.mem, self.disk]
    }

    /// The highest of the three bars, `None` when none was sampled.
    pub fn peak_load(&self) -> Option<f64> {
        self.bars().into_iter().flatten().reduce(f64::max)
    }

    pub fn backup_never(&self) -> bool {
        self.last_backup.is_none()
    }

    /// How bad this row is, 0 for a healthy one. Used to put problems first.
    pub fn severity(&self) -> u8 {
        let peak = self.peak_load().map_or(Level::Ok, level);
        if self.up == Some(false) {
            5
        } else if self.apps_probed > 0 && self.apps_running < self.apps_probed {
            4
        } else if self.backup_never() || self.backup_overdue || peak == Level::Crit {
            3
        } else if peak == Level::Warn {
            2
        } else if self.up.is_none() {
            1
        } else {
            0
        }
    }

    /// Seconds since the last good backup, a huge number when there never was one.
    fn backup_age(&self, now: i64) -> i64 {
        self.last_backup.map_or(i64::MAX, |t| (now - t).max(0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    /// Problems first, the default.
    Problems,
    Server,
    Where,
    Load,
    Services,
    Updates,
    Backup,
}

impl Sort {
    pub const COLUMNS: [Sort; 6] = [
        Sort::Server,
        Sort::Where,
        Sort::Load,
        Sort::Services,
        Sort::Updates,
        Sort::Backup,
    ];

    /// The value in the query string. Only these fixed words ever reach a link.
    pub fn code(self) -> &'static str {
        match self {
            Sort::Problems => "problems",
            Sort::Server => "server",
            Sort::Where => "where",
            Sort::Load => "load",
            Sort::Services => "services",
            Sort::Updates => "updates",
            Sort::Backup => "backup",
        }
    }

    /// Anything unknown means the default order, never an error.
    pub fn parse(s: Option<&str>) -> Sort {
        Sort::COLUMNS
            .into_iter()
            .find(|c| Some(c.code()) == s)
            .unwrap_or(Sort::Problems)
    }
}

/// Orders the rows. `desc` flips the chosen column; the default order ignores it.
/// Ties fall back to the name so the order never jumps between page views.
pub fn sort_rows(rows: &mut [ServerRow], by: Sort, desc: bool, now: i64) {
    rows.sort_by(|a, b| {
        let by_name = a.name.cmp(&b.name);
        let ord = match by {
            Sort::Problems => return b.severity().cmp(&a.severity()).then(by_name),
            Sort::Server => by_name,
            // No stored provider or update data: these columns compare equal.
            Sort::Where | Sort::Updates => std::cmp::Ordering::Equal,
            Sort::Load => a
                .peak_load()
                .unwrap_or(-1.0)
                .total_cmp(&b.peak_load().unwrap_or(-1.0)),
            Sort::Services => unhealthy(a).cmp(&unhealthy(b)),
            Sort::Backup => a.backup_age(now).cmp(&b.backup_age(now)),
        };
        (if desc { ord.reverse() } else { ord }).then(by_name)
    });
}

fn unhealthy(r: &ServerRow) -> usize {
    r.apps_total - r.apps_running.min(r.apps_total)
}

/// Which slice of `total` rows one page shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    /// The page shown, counted from 1 and kept inside the real range.
    pub number: usize,
    pub pages: usize,
    pub start: usize,
    pub end: usize,
}

pub fn paginate(total: usize, requested: Option<usize>) -> Page {
    let pages = total.div_ceil(PAGE_SIZE).max(1);
    let number = requested.unwrap_or(1).clamp(1, pages);
    let start = (number - 1) * PAGE_SIZE;
    Page {
        number,
        pages,
        start,
        end: (start + PAGE_SIZE).min(total),
    }
}

/// Time since `then` as a translation key and the number to put in it, rounded down.
/// `None` for the number means "just now".
/// The plural form is the one of `locale`.
pub fn since(locale: Locale, now: i64, then: i64) -> (String, Option<u64>) {
    let secs = (now - then).max(0) as u64;
    let (unit, n) = match secs {
        0..=59 => return ("home.srv.just_now".to_owned(), None),
        60..=3599 => ("minutes", secs / 60),
        3600..=86_399 => ("hours", secs / 3600),
        _ => ("days", secs / 86_400),
    };
    (
        format!("home.srv.ago.{unit}.{}", locale.plural_form(n)),
        Some(n),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str) -> ServerRow {
        ServerRow {
            id: uuid::Uuid::nil(),
            name: name.into(),
            up: Some(true),
            cpu: Some(10.0),
            mem: Some(20.0),
            disk: Some(30.0),
            apps_total: 2,
            apps_running: 2,
            apps_probed: 2,
            last_backup: Some(900),
            backup_overdue: false,
        }
    }

    fn names(rows: &[ServerRow]) -> Vec<&str> {
        rows.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn bar_colour_changes_strictly_above_the_limits() {
        assert_eq!(level(0.0), Level::Ok);
        assert_eq!(level(70.0), Level::Ok);
        assert_eq!(level(70.1), Level::Warn);
        assert_eq!(level(90.0), Level::Warn);
        assert_eq!(level(90.1), Level::Crit);
        assert_eq!(level(100.0), Level::Crit);
    }

    #[test]
    fn bar_width_stays_inside_the_bar() {
        assert_eq!(bar_width(-5.0), 0);
        assert_eq!(bar_width(42.4), 42);
        assert_eq!(bar_width(250.0), 100);
    }

    #[test]
    fn problems_come_first_in_the_default_order() {
        let mut down = row("d-down");
        down.up = Some(false);
        let mut hot = row("c-hot");
        hot.disk = Some(95.0);
        let mut never = row("b-never");
        never.last_backup = None;
        let mut broken = row("e-app");
        broken.apps_running = 1;
        let mut unknown = row("f-unknown");
        unknown.up = None;
        let mut rows = vec![row("a-fine"), unknown, hot, never, broken, down];
        sort_rows(&mut rows, Sort::Problems, false, 1000);
        assert_eq!(
            names(&rows),
            ["d-down", "e-app", "b-never", "c-hot", "f-unknown", "a-fine"]
        );
    }

    #[test]
    fn an_amber_bar_ranks_below_a_missing_backup() {
        let mut warm = row("a");
        warm.mem = Some(80.0);
        let mut overdue = row("b");
        overdue.backup_overdue = true;
        assert!(warm.severity() < overdue.severity());
    }

    #[test]
    fn sorting_by_a_column_and_flipping_it() {
        let mut a = row("a");
        a.cpu = Some(50.0);
        let mut b = row("b");
        b.mem = Some(80.0);
        let c = row("c");
        let mut rows = vec![a, b, c];
        sort_rows(&mut rows, Sort::Load, false, 1000);
        assert_eq!(names(&rows), ["c", "a", "b"]);
        sort_rows(&mut rows, Sort::Load, true, 1000);
        assert_eq!(names(&rows), ["b", "a", "c"]);
        sort_rows(&mut rows, Sort::Server, true, 1000);
        assert_eq!(names(&rows), ["c", "b", "a"]);
    }

    #[test]
    fn backup_sort_puts_never_at_the_far_end() {
        let mut old = row("old");
        old.last_backup = Some(100);
        let mut never = row("never");
        never.last_backup = None;
        let fresh = row("fresh");
        let mut rows = vec![never, old, fresh];
        sort_rows(&mut rows, Sort::Backup, false, 1000);
        assert_eq!(names(&rows), ["fresh", "old", "never"]);
    }

    #[test]
    fn columns_without_data_keep_name_order() {
        let mut rows = vec![row("b"), row("a")];
        sort_rows(&mut rows, Sort::Updates, true, 0);
        assert_eq!(names(&rows), ["a", "b"]);
    }

    #[test]
    fn unknown_sort_words_fall_back_to_the_default() {
        assert_eq!(Sort::parse(Some("load")), Sort::Load);
        assert_eq!(Sort::parse(Some("problems")), Sort::Problems);
        assert_eq!(Sort::parse(Some("name; drop")), Sort::Problems);
        assert_eq!(Sort::parse(None), Sort::Problems);
    }

    #[test]
    fn pages_hold_ten_and_clamp() {
        assert_eq!(
            paginate(0, None),
            Page {
                number: 1,
                pages: 1,
                start: 0,
                end: 0
            }
        );
        assert_eq!(paginate(10, Some(1)).pages, 1);
        let p = paginate(25, Some(3));
        assert_eq!((p.number, p.pages, p.start, p.end), (3, 3, 20, 25));
        let p = paginate(25, Some(99));
        assert_eq!(p.number, 3);
        assert_eq!(paginate(25, Some(0)).number, 1);
    }

    #[test]
    fn time_since_picks_the_unit_and_the_form() {
        let now = 1_000_000;
        assert_eq!(
            since(Locale::En, now, now - 30),
            ("home.srv.just_now".into(), None)
        );
        assert_eq!(
            since(Locale::En, now, now + 5).1,
            None,
            "a clock skew is just now"
        );
        assert_eq!(
            since(Locale::En, now, now - 60),
            ("home.srv.ago.minutes.one".into(), Some(1))
        );
        assert_eq!(
            since(Locale::En, now, now - 5 * 3600 - 59),
            ("home.srv.ago.hours.few".into(), Some(5))
        );
        assert_eq!(
            since(Locale::En, now, now - 2 * 86_400),
            ("home.srv.ago.days.two".into(), Some(2))
        );
        assert_eq!(
            since(Locale::En, now, now - 30 * 86_400),
            ("home.srv.ago.days.many".into(), Some(30))
        );
    }

    #[test]
    fn plural_form_boundaries() {
        for (n, expected) in [
            (0, "many"),
            (1, "one"),
            (2, "two"),
            (3, "few"),
            (10, "few"),
            (11, "many"),
            (u64::MAX, "many"),
        ] {
            assert_eq!(Locale::En.plural_form(n), expected, "n = {n}");
        }
    }

    #[test]
    fn every_key_that_since_returns_exists_in_both_languages() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        // Every unit, with a count that lands in each plural form.
        let mut seen = std::collections::BTreeSet::new();
        for unit_secs in [60_i64, 3600, 86_400] {
            for count in [1, 2, 3, 10, 11] {
                let (key, n) = since(Locale::En, 1_000_000_000, 1_000_000_000 - unit_secs * count);
                assert_eq!(n, Some(count as u64), "{key}");
                assert!(ar.contains_key(&key), "{key} missing in ar.json");
                assert!(en.contains_key(&key), "{key} missing in en.json");
                seen.insert(key);
            }
        }
        assert_eq!(seen.len(), 12, "3 units x 4 forms were reached: {seen:?}");
    }

    #[test]
    fn every_time_since_text_exists_in_both_languages() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for unit in ["minutes", "hours", "days"] {
            for form in ["one", "two", "few", "many"] {
                let k = format!("home.srv.ago.{unit}.{form}");
                assert!(ar.contains_key(&k) && en.contains_key(&k), "{k}");
            }
        }
    }
}
