//! Resource use per app. A container name changes with every deployment, so the monitor also
//! stores the numbers of an app's current container under the app itself (`app:<id>`). That
//! keeps one history across deployments, kept by the same retention as the other samples
//! (raw for 48 hours, then hourly for 30 days).
//!
//! Only CPU and memory are recorded: they are what `docker stats` prints in the same round.

use uuid::Uuid;

use super::{Entity, Sample};

/// The stored names of the two series.
pub const APP_CPU: &str = "app_cpu_pct";
pub const APP_MEM: &str = "app_mem_pct";
pub const METRICS: [&str; 2] = [APP_CPU, APP_MEM];

/// How far back a chart goes and how coarse its points are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Day,
    Week,
    Month,
}

impl Range {
    pub const ALL: [Range; 3] = [Range::Day, Range::Week, Range::Month];

    /// Anything unknown is the default: the query string is typed by the user.
    pub fn parse(s: Option<&str>) -> Range {
        Range::ALL
            .into_iter()
            .find(|r| Some(r.as_str()) == s)
            .unwrap_or(Range::Day)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Range::Day => "day",
            Range::Week => "week",
            Range::Month => "month",
        }
    }

    pub fn secs(self) -> i64 {
        match self {
            Range::Day => 86_400,
            Range::Week => 7 * 86_400,
            // The most the hourly rows keep.
            Range::Month => 30 * 86_400,
        }
    }

    /// One point per this many seconds: 144, 168 and 180 points, so a month loads as fast
    /// as a day.
    pub fn bucket_secs(self) -> i64 {
        match self {
            Range::Day => 600,
            Range::Week => 3600,
            Range::Month => 4 * 3600,
        }
    }
}

/// The app-level samples for one round. `apps` pairs each app with the container it runs now.
/// A container that is not running prints no numbers, so it adds nothing: a gap, not a zero.
pub fn app_samples(samples: &[Sample], apps: &[(Uuid, &str)]) -> Vec<Sample> {
    samples
        .iter()
        .filter_map(|s| {
            let Entity::Container(name) = &s.entity else {
                return None;
            };
            let metric = match s.metric {
                "container_cpu_pct" => APP_CPU,
                "container_mem_pct" => APP_MEM,
                _ => return None,
            };
            let (app, _) = apps.iter().find(|(_, c)| c == name)?;
            Some(Sample {
                entity: Entity::App(*app),
                metric,
                value: s.value,
            })
        })
        .collect()
}

/// One chart point: the bucket start (unix seconds), the average of the measurements in it,
/// the highest of them, and how many there were (a rolled-up hour counts as all its rows).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    pub at: i64,
    pub avg: f64,
    pub max: f64,
    pub n: i64,
}

/// Average and highest value of a whole period, or `None` without points. The average is
/// weighted by the number of measurements, so a thin bucket does not count as much as a full one.
pub fn summarize(points: &[Point]) -> Option<(f64, f64)> {
    let n: i64 = points.iter().map(|p| p.n).sum();
    if points.is_empty() || n <= 0 {
        return None;
    }
    let sum: f64 = points.iter().map(|p| p.avg * p.n as f64).sum();
    let max = points.iter().map(|p| p.max).fold(f64::MIN, f64::max);
    Some((sum / n as f64, max))
}

/// Splits points (time, value), oldest first, wherever the time between two neighbours is
/// more than `max_gap`. A chart draws each part as its own line, so a missing stretch is an
/// empty stretch.
pub fn segments(points: &[(i64, f64)], max_gap: i64) -> Vec<Vec<(i64, f64)>> {
    let mut out: Vec<Vec<(i64, f64)>> = Vec::new();
    for &p in points {
        match out.last_mut() {
            Some(cur) if cur.last().is_some_and(|l| p.0 - l.0 <= max_gap) => cur.push(p),
            _ => out.push(vec![p]),
        }
    }
    out
}

/// The gap that breaks a line: more than one and a half buckets.
pub fn max_gap(range: Range) -> i64 {
    range.bucket_secs() * 3 / 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(entity: Entity, metric: &'static str, value: f64) -> Sample {
        Sample {
            entity,
            metric,
            value,
        }
    }

    #[test]
    fn a_range_is_read_from_text_and_falls_back_to_a_day() {
        assert_eq!(Range::parse(Some("week")), Range::Week);
        assert_eq!(Range::parse(Some("month")), Range::Month);
        assert_eq!(Range::parse(Some("day")), Range::Day);
        for odd in [
            None,
            Some(""),
            Some("year"),
            Some("WEEK"),
            Some("week; drop"),
        ] {
            assert_eq!(Range::parse(odd), Range::Day, "{odd:?}");
        }
    }

    #[test]
    fn every_range_stays_inside_retention_and_draws_few_points() {
        for r in Range::ALL {
            assert!(r.secs() <= super::super::HOURLY_KEEP_SECS, "{r:?}");
            let points = r.secs() / r.bucket_secs();
            assert!((100..=200).contains(&points), "{r:?}: {points} points");
            assert_eq!(Range::parse(Some(r.as_str())), r);
        }
    }

    #[test]
    fn container_numbers_become_the_apps_numbers_and_nothing_else_does() {
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let apps = [(a, "qalaa-web-11111111"), (b, "qalaa-db-22222222")];
        let web = || Entity::Container("qalaa-web-11111111".into());
        let samples = [
            sample(web(), "container_cpu_pct", 12.5),
            sample(web(), "container_mem_pct", 3.0),
            sample(web(), "container_restart_count", 4.0),
            sample(
                Entity::Container("qalaa-web-00000000".into()),
                "container_cpu_pct",
                99.0,
            ),
            sample(Entity::Container("other".into()), "container_cpu_pct", 50.0),
            sample(Entity::Server, "cpu_pct", 70.0),
            sample(Entity::App(a), "app_health_ok", 1.0),
        ];
        let got = app_samples(&samples, &apps);
        assert_eq!(
            got,
            vec![
                sample(Entity::App(a), APP_CPU, 12.5),
                sample(Entity::App(a), APP_MEM, 3.0),
            ],
            "an old container of the same app, an unknown container and other metrics add nothing"
        );
        assert!(app_samples(&[], &apps).is_empty());
        assert!(app_samples(&samples, &[]).is_empty());
    }

    fn pt(at: i64, avg: f64, max: f64, n: i64) -> Point {
        Point { at, avg, max, n }
    }

    #[test]
    fn the_period_average_counts_every_measurement_once_and_the_peak_is_a_real_one() {
        assert_eq!(summarize(&[]), None);
        assert_eq!(summarize(&[pt(0, 5.0, 5.0, 0)]), None);
        // Ten measurements of 0 and one of 100: the average is 100 / 11, not 50.
        let (avg, max) = summarize(&[pt(0, 0.0, 0.0, 10), pt(600, 100.0, 100.0, 1)]).unwrap();
        assert!((avg - 100.0 / 11.0).abs() < 1e-9, "{avg}");
        assert!((max - 100.0).abs() < 1e-9);
        // A bucket averaging 10 whose highest measurement was 100: the peak shows 100.
        let (_, max) = summarize(&[pt(0, 10.0, 100.0, 10)]).unwrap();
        assert!((max - 100.0).abs() < 1e-9);
        // Equal counts: the plain mean.
        let (avg, _) = summarize(&[pt(0, 10.0, 10.0, 2), pt(1, 30.0, 30.0, 2)]).unwrap();
        assert!((avg - 20.0).abs() < 1e-9);
    }

    #[test]
    fn a_missing_stretch_splits_the_line() {
        assert!(segments(&[], 900).is_empty());
        assert_eq!(segments(&[(0, 1.0)], 900), vec![vec![(0, 1.0)]]);
        let pts = [
            (0, 1.0),
            (600, 2.0),
            (1200, 3.0),
            (3600, 4.0),
            (4200, 5.0),
            (9000, 6.0),
        ];
        assert_eq!(
            segments(&pts, 900),
            vec![
                vec![(0, 1.0), (600, 2.0), (1200, 3.0)],
                vec![(3600, 4.0), (4200, 5.0)],
                vec![(9000, 6.0)],
            ]
        );
        // Exactly the limit still joins; one second more does not.
        assert_eq!(segments(&[(0, 1.0), (900, 2.0)], 900).len(), 1);
        assert_eq!(segments(&[(0, 1.0), (901, 2.0)], 900).len(), 2);
    }

    #[test]
    fn one_missing_bucket_is_a_gap_but_a_whole_bucket_is_not() {
        for r in Range::ALL {
            let b = r.bucket_secs();
            assert_eq!(
                segments(&[(0, 0.0), (b, 0.0)], max_gap(r)).len(),
                1,
                "{r:?}"
            );
            assert_eq!(
                segments(&[(0, 0.0), (2 * b, 0.0)], max_gap(r)).len(),
                2,
                "{r:?}"
            );
        }
    }
}
