//! Recovering the apps of a lost server on another one. This file is the pure part: the plan
//! (which stored backup each database and volume of each app comes back from), the rows of
//! the checklist the plan turns into, and the small checks on the owner's input. Nothing here
//! touches a database, a server or the clock, so every rule is tested without any of them.

use uuid::Uuid;

use crate::backup::spec::Kind;

/// A succeeded backup that could be restored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub backup: Uuid,
    pub finished_at: i64,
}

/// One backup target of an app, with every restorable backup it has.
#[derive(Debug, Clone)]
pub struct TargetIn {
    pub target: Uuid,
    pub kind: Kind,
    /// The database name or the volume name, for the owner to read.
    pub label: String,
    pub candidates: Vec<Candidate>,
}

#[derive(Debug, Clone)]
pub struct AppIn {
    pub app: Uuid,
    pub name: String,
    /// A managed database: it is created again, and comes before the apps that use it.
    pub is_database: bool,
    pub targets: Vec<TargetIn>,
    /// Volumes the app mounts that no backup target covers.
    pub volumes: Vec<String>,
}

/// What happens to the data of one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    Restore {
        backup: Uuid,
        backup_at: i64,
    },
    /// No backup at or before the point: the data starts empty.
    Empty,
    /// The panel restores only PostgreSQL and volumes: the data starts empty.
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataItem {
    pub target: Uuid,
    pub kind: Kind,
    pub label: String,
    pub data: Data,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanApp {
    pub app: Uuid,
    pub name: String,
    pub is_database: bool,
    pub data: Vec<DataItem>,
    /// Volumes without a backup target: the deploy creates them empty on the new server.
    pub volumes: Vec<String>,
}

impl PlanApp {
    /// True when a move leaves data of this app behind.
    pub fn move_leaves_data(&self) -> bool {
        !self.volumes.is_empty() || self.data.iter().any(|d| d.data == Data::Unsupported)
    }

    /// True when a recovery starts some data of this app empty.
    pub fn recovery_leaves_data(&self) -> bool {
        !self.volumes.is_empty()
            || self
                .data
                .iter()
                .any(|d| !matches!(d.data, Data::Restore { .. }))
    }
}

/// The newest backup that finished at or before `point`.
pub fn pick(candidates: &[Candidate], point: i64) -> Option<&Candidate> {
    candidates
        .iter()
        .filter(|c| c.finished_at <= point)
        .max_by_key(|c| c.finished_at)
}

fn restorable(kind: Kind) -> bool {
    // A volume is not restored: the deploy mounts it on the new server, empty, and there is
    // no step that fills it.
    matches!(kind, Kind::Postgres)
}

/// The plan for every app: databases first (the apps that use them come after), then by name.
pub fn build_plan(apps: Vec<AppIn>, point: i64) -> Vec<PlanApp> {
    let mut plan: Vec<PlanApp> = apps
        .into_iter()
        .map(|a| PlanApp {
            app: a.app,
            name: a.name,
            is_database: a.is_database,
            volumes: a.volumes,
            data: a
                .targets
                .into_iter()
                .map(|t| DataItem {
                    data: if !restorable(t.kind) {
                        Data::Unsupported
                    } else {
                        pick(&t.candidates, point).map_or(Data::Empty, |c| Data::Restore {
                            backup: c.backup,
                            backup_at: c.finished_at,
                        })
                    },
                    target: t.target,
                    kind: t.kind,
                    label: t.label,
                })
                .collect(),
        })
        .collect();
    plan.sort_by(|a, b| {
        b.is_database
            .cmp(&a.is_database)
            .then_with(|| a.name.cmp(&b.name))
    });
    plan
}

/// Every app, its data targets and what happens to each (the backup restored, or empty or
/// unsupported), in plan order. The owner confirms this, and the confirm step refuses to
/// start if the plan is not the same any more, so no app is moved without having been seen.
pub fn fingerprint(plan: &[PlanApp]) -> String {
    plan.iter()
        .map(|a| {
            let data: Vec<String> = a
                .data
                .iter()
                .map(|d| match &d.data {
                    Data::Restore { backup, .. } => format!("{}={backup}", d.target),
                    Data::Empty => format!("{}=empty", d.target),
                    Data::Unsupported => format!("{}=unsupported", d.target),
                })
                .collect();
            let volumes: String = a.volumes.iter().map(|v| format!(",{v}")).collect();
            format!("{}:{}{volumes}", a.app, data.join(","))
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// The new server must be another server than the lost one.
pub fn check_servers(from: Uuid, to: Uuid) -> Result<(), &'static str> {
    if from == to {
        Err("recover.invalid.same_server")
    } else {
        Ok(())
    }
}

/// `YYYY-MM-DD HH:MM` (UTC), or empty for now. Never a time in the future, because a
/// recovery point later than now would mean a backup that does not exist yet.
pub fn parse_point(text: &str, now: i64) -> Result<i64, &'static str> {
    const BAD: &str = "recover.invalid.point";
    let t = text.trim();
    if t.is_empty() {
        return Ok(now);
    }
    let b = t.as_bytes();
    let separators = b.len() == 16
        && b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b' ' || b[10] == b'T')
        && b[13] == b':';
    if !separators {
        return Err(BAD);
    }
    let num = |from: usize, to: usize| -> Result<i64, &'static str> {
        let s = &t[from..to];
        if s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse().map_err(|_| BAD)
        } else {
            Err(BAD)
        }
    };
    let (y, m, d, h, min) = (
        num(0, 4)?,
        num(5, 7)?,
        num(8, 10)?,
        num(11, 13)?,
        num(14, 16)?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || min > 59 {
        return Err(BAD);
    }
    let secs = days_from_civil(y, m, d) * 86_400 + h * 3600 + min * 60;
    // A day that does not exist (31 February) rolls over: refuse it by converting back.
    if civil_day(secs) != (y, m, d) || secs > now {
        return Err(BAD);
    }
    Ok(secs)
}

/// Howard Hinnant's days-from-civil.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_day(secs: i64) -> (i64, i64, i64) {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

// ---- the checklist -----------------------------------------------------------------

/// Codes a step can carry that are not backup codes (those are translated as
/// `backups.code.*`). Each has a `recover.code.*` text.
pub const CODES: &[&str] = &[
    "no_app",
    "moved_elsewhere",
    "deploy_busy",
    "deploy_failed",
    "health_failed",
    "proxy_failed",
    "previous_failed",
    "no_backup",
    "unsupported_kind",
    "no_domains",
    "check_off",
    "internal",
    "backup_missing",
    "interrupted",
    "backup_failed",
    "backup_timeout",
    "stop_failed",
    "no_container",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepKind {
    /// A move only: a fresh backup of a target on the old server, taken before anything else.
    Backup,
    /// The app record moves to the new server.
    Move,
    /// The app is deployed there from the digest it last ran, with no domain switched.
    Deploy,
    Restore,
    /// The app answers its health check again, after its data is back.
    Health,
    /// The app's domains are switched to the new server. Last, and only after Health.
    Domains,
    /// A move only: the old copy is stopped, not deleted, once the new one serves.
    Stop,
}

impl StepKind {
    pub const ALL: [StepKind; 7] = [
        StepKind::Backup,
        StepKind::Move,
        StepKind::Deploy,
        StepKind::Restore,
        StepKind::Health,
        StepKind::Domains,
        StepKind::Stop,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            StepKind::Backup => "backup",
            StepKind::Stop => "stop",
            StepKind::Move => "move",
            StepKind::Deploy => "deploy",
            StepKind::Restore => "restore",
            StepKind::Health => "health",
            StepKind::Domains => "domains",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }
}

/// One checklist row, before it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seed {
    pub app: Uuid,
    pub app_name: String,
    pub kind: StepKind,
    pub target: Option<Uuid>,
    pub backup: Option<Uuid>,
    pub label: String,
    /// Set when the step is known not to run: the code the checklist shows.
    pub skip: Option<&'static str>,
}

/// The checklist of a plan, in the order it runs.
pub fn seeds(plan: &[PlanApp]) -> Vec<Seed> {
    let mut out = Vec::new();
    for a in plan {
        let row = |kind, target, backup, label: &str, skip| Seed {
            app: a.app,
            app_name: a.name.clone(),
            kind,
            target,
            backup,
            label: label.to_owned(),
            skip,
        };
        out.push(row(StepKind::Move, None, None, "", None));
        out.push(row(StepKind::Deploy, None, None, "", None));
        for d in &a.data {
            let (backup, skip) = match &d.data {
                Data::Restore { backup, .. } => (Some(*backup), None),
                Data::Empty => (None, Some("no_backup")),
                Data::Unsupported => (None, Some("unsupported_kind")),
            };
            out.push(row(
                StepKind::Restore,
                Some(d.target),
                backup,
                &d.label,
                skip,
            ));
        }
        // A database has no health check of its own to wait for and no domain.
        if !a.is_database {
            out.push(row(StepKind::Health, None, None, "", None));
            out.push(row(StepKind::Domains, None, None, "", None));
        }
    }
    out
}

/// The checklist of moving one live app. Every PostgreSQL target is backed up first (so the
/// copy is current) and restored on the new server; other targets are listed as not copied.
/// The record flips to the new server inside the Domains step, so a failure before it leaves
/// the app on the old server; the old copy is stopped last.
pub fn move_seeds(a: &PlanApp) -> Vec<Seed> {
    let row = |kind, target, label: &str, skip| Seed {
        app: a.app,
        app_name: a.name.clone(),
        kind,
        target,
        backup: None,
        label: label.to_owned(),
        skip,
    };
    let copied: Vec<&DataItem> = a
        .data
        .iter()
        .filter(|d| d.data != Data::Unsupported)
        .collect();
    let mut out: Vec<Seed> = copied
        .iter()
        .map(|d| row(StepKind::Backup, Some(d.target), &d.label, None))
        .collect();
    out.push(row(StepKind::Deploy, None, "", None));
    for d in &a.data {
        let skip = (d.data == Data::Unsupported).then_some("unsupported_kind");
        out.push(row(StepKind::Restore, Some(d.target), &d.label, skip));
    }
    out.push(row(StepKind::Health, None, "", None));
    out.push(row(StepKind::Domains, None, "", None));
    out.push(row(StepKind::Stop, None, "", None));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    #[test]
    fn civil_day_gives_literal_dates_across_leap_days() {
        for (secs, want) in [
            (0, (1970, 1, 1)),
            (951_782_400, (2000, 2, 29)),
            (4_107_456_000, (2100, 2, 28)),
            (4_107_542_400, (2100, 3, 1)),
            (1_735_603_200, (2024, 12, 31)),
            (1_735_689_600, (2025, 1, 1)),
        ] {
            assert_eq!(civil_day(secs), want, "{secs}");
        }
    }

    #[test]
    fn civil_day_flips_exactly_at_utc_midnight() {
        assert_eq!(civil_day(1_735_689_599), (2024, 12, 31));
        assert_eq!(civil_day(1_735_689_600), (2025, 1, 1));
        assert_eq!(civil_day(1_735_689_601), (2025, 1, 1));
        assert_eq!(civil_day(-1), (1969, 12, 31));
    }

    #[test]
    fn days_from_civil_inverts_civil_day_at_the_edges() {
        assert_eq!(days_from_civil(2000, 2, 29), 11_016);
        assert_eq!(days_from_civil(2100, 3, 1), 47_541);
        assert_eq!(days_from_civil(1970, 1, 1), 0);
    }

    fn cand(n: u8, at: i64) -> Candidate {
        Candidate {
            backup: id(n),
            finished_at: at,
        }
    }

    fn target(n: u8, kind: Kind, candidates: Vec<Candidate>) -> TargetIn {
        TargetIn {
            target: id(n),
            kind,
            label: format!("t{n}"),
            candidates,
        }
    }

    fn app(n: u8, name: &str, is_database: bool, targets: Vec<TargetIn>) -> AppIn {
        AppIn {
            app: id(n),
            name: name.into(),
            is_database,
            targets,
            volumes: Vec::new(),
        }
    }

    #[test]
    fn the_newest_backup_at_or_before_the_point_is_picked() {
        let c = [cand(1, 100), cand(2, 200), cand(3, 300)];
        assert_eq!(pick(&c, 250), Some(&c[1]));
        assert_eq!(pick(&c, 200), Some(&c[1]), "the point itself counts");
        assert_eq!(pick(&c, 999), Some(&c[2]));
        assert_eq!(pick(&c, 99), None);
        assert_eq!(pick(&[], 5), None);
    }

    #[test]
    fn a_target_without_a_backup_starts_empty_and_is_listed() {
        let plan = build_plan(
            vec![app(
                1,
                "shop",
                false,
                vec![
                    target(10, Kind::Postgres, vec![cand(1, 500)]),
                    target(11, Kind::Postgres, vec![]),
                    target(12, Kind::Postgres, vec![cand(2, 900)]),
                ],
            )],
            600,
        );
        let d = &plan[0].data;
        assert_eq!(
            d[0].data,
            Data::Restore {
                backup: id(1),
                backup_at: 500
            }
        );
        assert_eq!(d[1].data, Data::Empty);
        assert_eq!(d[2].data, Data::Empty, "its only backup is after the point");
        assert_eq!(
            fingerprint(&plan),
            format!(
                "{}:{}={},{}=empty,{}=empty",
                id(1),
                id(10),
                id(1),
                id(11),
                id(12)
            )
        );
    }

    #[test]
    fn a_volume_is_listed_but_never_restored() {
        let plan = build_plan(
            vec![app(
                1,
                "a",
                false,
                vec![target(10, Kind::Volume, vec![cand(1, 1)])],
            )],
            10,
        );
        assert_eq!(plan[0].data[0].data, Data::Unsupported);
    }

    #[test]
    fn the_fingerprint_changes_when_an_app_without_backups_appears() {
        let one = vec![app(1, "a", false, vec![])];
        let two = vec![app(1, "a", false, vec![]), app(2, "b", false, vec![])];
        assert_ne!(
            fingerprint(&build_plan(one, 5)),
            fingerprint(&build_plan(two, 5))
        );
    }

    #[test]
    fn mysql_is_listed_but_never_restored() {
        let plan = build_plan(
            vec![app(
                1,
                "a",
                false,
                vec![target(10, Kind::Mysql, vec![cand(1, 1)])],
            )],
            10,
        );
        assert_eq!(plan[0].data[0].data, Data::Unsupported);
        assert_eq!(
            fingerprint(&plan),
            format!("{}:{}=unsupported", id(1), id(10))
        );
    }

    #[test]
    fn databases_come_first_then_apps_by_name() {
        let plan = build_plan(
            vec![
                app(1, "zeta", false, vec![]),
                app(2, "alpha", false, vec![]),
                app(3, "db-main", true, vec![]),
            ],
            0,
        );
        let names: Vec<&str> = plan.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["db-main", "alpha", "zeta"]);
    }

    #[test]
    fn the_new_server_must_differ_from_the_lost_one() {
        assert_eq!(
            check_servers(id(1), id(1)),
            Err("recover.invalid.same_server")
        );
        assert_eq!(check_servers(id(1), id(2)), Ok(()));
    }

    #[test]
    fn the_point_is_parsed_checked_and_never_in_the_future() {
        let now = 1_800_000_000; // 2027-01-15 08:00 UTC
        assert_eq!(parse_point("", now), Ok(now));
        assert_eq!(parse_point("  ", now), Ok(now));
        assert_eq!(parse_point("1970-01-02 00:00", now), Ok(86_400));
        assert_eq!(parse_point("1970-01-02T00:01", now), Ok(86_460));
        assert_eq!(parse_point("2027-01-15 08:00", now), Ok(now));
        for bad in [
            "2027-01-15 08:01",
            "2030-01-01 00:00",
            "2026-02-31 10:00",
            "2026-13-01 10:00",
            "2026-01-01 24:00",
            "2026-01-01 10:60",
            "yesterday",
            "2026-1-1 10:00",
            "2026-01-01",
            "2026-01-01 10:00:00",
            "20x6-01-01 10:00",
        ] {
            assert_eq!(parse_point(bad, now), Err("recover.invalid.point"), "{bad}");
        }
    }

    #[test]
    fn the_checklist_follows_the_plan_and_marks_what_will_not_run() {
        let plan = build_plan(
            vec![
                app(
                    1,
                    "db",
                    true,
                    vec![target(10, Kind::Postgres, vec![cand(1, 1)])],
                ),
                app(2, "web", false, vec![target(11, Kind::Postgres, vec![])]),
            ],
            5,
        );
        let s = seeds(&plan);
        let shape: Vec<(&str, StepKind, Option<&str>)> = s
            .iter()
            .map(|x| (x.app_name.as_str(), x.kind, x.skip))
            .collect();
        assert_eq!(
            shape,
            [
                ("db", StepKind::Move, None),
                ("db", StepKind::Deploy, None),
                ("db", StepKind::Restore, None),
                ("web", StepKind::Move, None),
                ("web", StepKind::Deploy, None),
                ("web", StepKind::Restore, Some("no_backup")),
                ("web", StepKind::Health, None),
                ("web", StepKind::Domains, None),
            ]
        );
        assert_eq!(s[2].backup, Some(id(1)));
        assert_eq!(s[5].backup, None);
    }

    #[test]
    fn domains_are_always_the_last_step_of_an_app_that_has_them() {
        let plan = build_plan(
            vec![app(
                1,
                "web",
                false,
                vec![target(10, Kind::Postgres, vec![cand(1, 1)])],
            )],
            5,
        );
        let kinds: Vec<StepKind> = seeds(&plan).iter().map(|s| s.kind).collect();
        assert_eq!(kinds.last(), Some(&StepKind::Domains));
        assert!(
            kinds.iter().position(|k| *k == StepKind::Health)
                < kinds.iter().position(|k| *k == StepKind::Domains)
        );
        assert!(
            kinds.iter().position(|k| *k == StepKind::Restore)
                < kinds.iter().position(|k| *k == StepKind::Health)
        );
    }

    #[test]
    fn a_move_backs_up_first_switches_late_and_stops_the_old_copy_last() {
        let plan = build_plan(
            vec![app(
                1,
                "web",
                false,
                vec![
                    target(10, Kind::Postgres, vec![]),
                    target(11, Kind::Volume, vec![cand(1, 1)]),
                ],
            )],
            5,
        );
        let s = move_seeds(&plan[0]);
        let shape: Vec<(StepKind, Option<&str>)> = s.iter().map(|x| (x.kind, x.skip)).collect();
        assert_eq!(
            shape,
            [
                (StepKind::Backup, None),
                (StepKind::Deploy, None),
                (StepKind::Restore, None),
                (StepKind::Restore, Some("unsupported_kind")),
                (StepKind::Health, None),
                (StepKind::Domains, None),
                (StepKind::Stop, None),
            ]
        );
        // A restore never names a backup: it takes the one the first step just made.
        assert!(s.iter().all(|x| x.backup.is_none()));
        assert_eq!(s[0].target, Some(id(10)));
    }

    #[test]
    fn step_kinds_round_trip() {
        for k in StepKind::ALL {
            assert_eq!(StepKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(StepKind::parse("other"), None);
    }

    #[test]
    fn a_volume_without_a_target_is_data_left_behind() {
        let mut a = app(1, "shop", false, vec![]);
        let bare = build_plan(vec![a.clone()], 5);
        assert!(!bare[0].move_leaves_data() && !bare[0].recovery_leaves_data());
        a.volumes = vec!["qalaa-shop-uploads".into()];
        let plan = build_plan(vec![a], 5);
        assert!(plan[0].move_leaves_data() && plan[0].recovery_leaves_data());
        assert_ne!(fingerprint(&bare), fingerprint(&plan));
        // A database with no backup yet is copied by a move and starts empty in a recovery.
        let pg = build_plan(
            vec![app(2, "a", false, vec![target(10, Kind::Postgres, vec![])])],
            5,
        );
        assert!(!pg[0].move_leaves_data() && pg[0].recovery_leaves_data());
    }
}
