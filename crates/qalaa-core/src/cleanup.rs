//! Docker disk cleanup: reading what Docker reports and choosing what to remove. Every
//! function is pure and works on the text of read-only commands, so the choice is tested
//! without a server. The shell side is in `qalaa-ssh`.
//!
//! What is removed, and only this:
//! - images no container uses, that are older than a day, and that are either untagged
//!   leftovers or an old version of an app Qalaa manages, and that are not the pinned
//!   digest or one of the digests an app can still roll back to;
//! - stopped containers that Qalaa did not start, stopped for more than a day;
//! - build cache older than a day.
//!
//! Volumes are listed and never removed.

use std::collections::HashSet;

use crate::backup::spec::valid_docker_name;
use crate::cron::days_from_civil;
use crate::deploy::{Digest, ImageRepo};

/// Nothing younger than this is removed, so a build or deploy in progress is safe.
pub const MIN_AGE_SECS: i64 = 86_400;

/// Docker prints sizes in decimal units: `0B`, `13.5kB`, `1.2GB`. A trailing
/// `(45%)`, as in the reclaimable column, is ignored.
pub fn parse_size(s: &str) -> Option<u64> {
    let first = s.split_whitespace().next()?;
    let split = first.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
    let (num, unit) = first.split_at(split);
    let n: f64 = num
        .parse()
        .ok()
        .filter(|n: &f64| n.is_finite() && *n >= 0.0)?;
    let mult = match unit.to_ascii_lowercase().as_str() {
        "b" => 1.0,
        "kb" => 1e3,
        "mb" => 1e6,
        "gb" => 1e9,
        "tb" => 1e12,
        "pb" => 1e15,
        _ => return None,
    };
    Some((n * mult).round() as u64)
}

/// One line of `docker system df`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DfRow {
    pub kind: String,
    pub total: u64,
    pub active: u64,
    pub size: u64,
    pub reclaimable: u64,
}

/// Tab separated: type, total count, active, size, reclaimable.
pub fn parse_system_df(out: &str) -> Vec<DfRow> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let [kind, total, active, size, reclaimable] = f[..] else {
                return None;
            };
            Some(DfRow {
                kind: kind.trim().to_owned(),
                total: total.trim().parse().ok()?,
                active: active.trim().parse().ok()?,
                size: parse_size(size)?,
                reclaimable: parse_size(reclaimable)?,
            })
        })
        .collect()
}

/// Everything Docker holds, in bytes: images, containers, volumes and build cache.
pub fn df_total(rows: &[DfRow]) -> u64 {
    rows.iter().map(|r| r.size).sum()
}

pub fn df_row<'a>(rows: &'a [DfRow], kind: &str) -> Option<&'a DfRow> {
    rows.iter().find(|r| r.kind == kind)
}

/// Bytes freed between two readings of `df_total`. Never negative: something else may
/// have written to Docker in between.
pub fn freed(before: u64, after: u64) -> u64 {
    before.saturating_sub(after)
}

/// `df -P -k` of the root file system: percent used, the way the monitor counts it.
pub fn parse_disk_used_pct(out: &str) -> Option<f64> {
    let line = out.lines().rfind(|l| !l.trim().is_empty())?;
    let f: Vec<&str> = line.split_whitespace().collect();
    if f.len() < 6 {
        return None;
    }
    let used: f64 = f[2].parse().ok()?;
    let avail: f64 = f[3].parse().ok()?;
    (used + avail > 0.0).then(|| 100.0 * used / (used + avail))
}

fn image_id(s: &str) -> Option<String> {
    let hex = s.strip_prefix("sha256:").unwrap_or(s);
    (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| format!("sha256:{hex}"))
}

fn tag_ok(t: &str) -> bool {
    (1..=128).contains(&t.len())
        && t.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// One row of `docker image ls -a --digests --no-trunc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRow {
    pub id: String,
    /// Empty when Docker prints `<none>`.
    pub repo: String,
    pub tag: String,
    pub digest: String,
    pub size: u64,
    /// Unix seconds; `None` when Docker's text could not be read, which keeps the image.
    pub created_at: Option<i64>,
}

/// `2026-12-10 09:30:12 +0200 EET` (what `{{.CreatedAt}}` prints) to unix seconds.
pub fn parse_created_at(s: &str) -> Option<i64> {
    let mut it = s.split_whitespace();
    let (date, time, zone) = (it.next()?, it.next()?, it.next()?);
    let local = parse_docker_time(&format!("{date}T{time}"))?;
    let z = zone.as_bytes();
    let ok =
        z.len() == 5 && (z[0] == b'+' || z[0] == b'-') && z[1..].iter().all(u8::is_ascii_digit);
    if !ok {
        return None;
    }
    let (h, m): (i64, i64) = (zone[1..3].parse().ok()?, zone[3..5].parse().ok()?);
    let off = h * 3600 + m * 60;
    Some(if z[0] == b'-' {
        local + off
    } else {
        local - off
    })
}

/// Tab separated: id, repository, tag, digest, size, created. A row that does not look right is
/// dropped, so nothing odd can reach a command.
pub fn parse_images(out: &str) -> Vec<ImageRow> {
    let none = |s: &str| {
        let s = s.trim();
        if s == "<none>" {
            String::new()
        } else {
            s.to_owned()
        }
    };
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let [id, repo, tag, digest, size, created] = f[..] else {
                return None;
            };
            let (repo, tag, digest) = (none(repo), none(tag), none(digest));
            let ok = (repo.is_empty() || ImageRepo::parse(&repo).is_ok())
                && (tag.is_empty() || tag_ok(&tag))
                && (digest.is_empty() || Digest::parse(&digest).is_ok());
            if !ok {
                return None;
            }
            Some(ImageRow {
                id: image_id(id.trim())?,
                repo,
                tag,
                digest,
                size: parse_size(size).unwrap_or(0),
                created_at: parse_created_at(created.trim()),
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerRow {
    pub id: String,
    pub name: String,
    /// `running`, `exited`, `created`, `dead`, ...
    pub state: String,
    pub image_id: String,
    /// Started by Qalaa (label `qalaa.managed=true`).
    pub managed: bool,
    /// Unix seconds when it stopped; `None` when it never ran.
    pub finished_at: Option<i64>,
}

/// `YYYY-MM-DDTHH:MM:SS...` to unix seconds. Fractions and the zone suffix are ignored
/// (Docker prints UTC). The zero time `0001-01-01...` gives `None`.
pub fn parse_docker_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |a: usize, z: usize| s.get(a..z)?.parse::<u32>().ok();
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, se) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if y < 1970 || !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60
    {
        return None;
    }
    Some(days_from_civil(i64::from(y), mo, d) * 86_400 + i64::from(h * 3600 + mi * 60 + se))
}

/// `docker inspect` of every container with the format
/// `id|name|state|image|label|finished`, one per line.
pub fn parse_containers(out: &str) -> Vec<ContainerRow> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.trim().split('|').collect();
            let [id, name, state, image, label, finished] = f[..] else {
                return None;
            };
            let id = id.trim();
            let hex = id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
            let name = name.trim().trim_start_matches('/');
            (hex && valid_docker_name(name)).then(|| ContainerRow {
                id: id.to_ascii_lowercase(),
                name: name.to_owned(),
                state: state.trim().to_owned(),
                image_id: image_id(image.trim()).unwrap_or_default(),
                managed: label.trim() == "true",
                finished_at: parse_docker_time(finished.trim()),
            })
        })
        .collect()
}

/// Names of volumes nobody uses, listed for the person and never removed.
pub fn parse_volumes(out: &str) -> Vec<String> {
    let mut v: Vec<String> = out
        .lines()
        .map(str::trim)
        .filter(|n| valid_docker_name(n))
        .map(str::to_owned)
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Stopped containers that may go: not started by Qalaa, state `exited` or `dead`, and
/// stopped more than `MIN_AGE_SECS` ago.
pub fn stale_containers(all: &[ContainerRow], now: i64) -> Vec<&ContainerRow> {
    all.iter()
        .filter(|c| !c.managed)
        .filter(|c| matches!(c.state.as_str(), "exited" | "dead"))
        .filter(|c| c.finished_at.is_some_and(|t| now - t >= MIN_AGE_SECS))
        .collect()
}

/// Everything the inventory script reports, parsed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Inventory {
    pub df: Vec<DfRow>,
    pub disk_used_pct: Option<f64>,
    pub containers: Vec<ContainerRow>,
    pub images: Vec<ImageRow>,
    pub volumes: Vec<String>,
}

pub fn parse_inventory(out: &str) -> Inventory {
    let s = crate::secchecks::sections(out);
    let text = |name: &str| s.get(name).map(|(l, _)| l.join("\n")).unwrap_or_default();
    Inventory {
        df: parse_system_df(&text("df")),
        disk_used_pct: parse_disk_used_pct(&text("disk")),
        containers: parse_containers(&text("ctr")),
        images: parse_images(&text("img")),
        volumes: parse_volumes(&text("vol")),
    }
}

/// How many containers a `docker rm` printed back (it prints each removed id).
pub fn count_removed_containers(out: &str) -> u32 {
    let n = out
        .lines()
        .map(str::trim)
        .filter(|l| (12..=64).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_hexdigit()))
        .count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// How many images a `docker rmi` really deleted (it prints `Deleted: sha256:...`).
pub fn count_deleted_images(out: &str) -> u32 {
    let n = out
        .lines()
        .filter(|l| l.trim().starts_with("Deleted: sha256:"))
        .count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// What Qalaa must keep, taken from the database.
#[derive(Debug, Clone, Default)]
pub struct Keep {
    /// Image repositories of the apps Qalaa manages on this server.
    pub app_repos: HashSet<String>,
    /// `(repository, digest)` of every pinned digest and every digest an app can roll
    /// back to.
    pub rollback: HashSet<(String, String)>,
}

/// The images to remove and how much they hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImagePlan {
    /// What `docker rmi` takes: an image id for an untagged leftover, otherwise
    /// `repo@digest` or `repo:tag`.
    pub refs: Vec<String>,
    pub bytes: u64,
}

/// Rows of `docker image ls` older than a day (an image with no readable age is kept),
/// against the image ids that containers use and the rollback set.
///
/// An image id is protected when any of its rows is used by a container or is kept for
/// rollback, so a shared image is never half-removed.
pub fn plan_images(
    rows: &[ImageRow],
    used_ids: &HashSet<String>,
    keep: &Keep,
    now: i64,
) -> ImagePlan {
    let kept = |r: &ImageRow| {
        used_ids.contains(&r.id)
            || (!r.digest.is_empty() && keep.rollback.contains(&(r.repo.clone(), r.digest.clone())))
    };
    let protected: HashSet<&str> = rows
        .iter()
        .filter(|r| kept(r))
        .map(|r| r.id.as_str())
        .collect();
    let mut plan = ImagePlan::default();
    let mut counted: HashSet<&str> = HashSet::new();
    let old = |r: &ImageRow| r.created_at.is_some_and(|t| now - t >= MIN_AGE_SECS);
    for r in rows
        .iter()
        .filter(|r| !protected.contains(r.id.as_str()) && old(r))
    {
        let dangling = r.repo.is_empty() && r.tag.is_empty();
        let old_app_version = keep.app_repos.contains(&r.repo);
        if !(dangling || old_app_version) {
            continue;
        }
        let reference = if dangling {
            r.id.clone()
        } else if !r.tag.is_empty() {
            format!("{}:{}", r.repo, r.tag)
        } else if !r.digest.is_empty() {
            format!("{}@{}", r.repo, r.digest)
        } else {
            continue;
        };
        if !plan.refs.contains(&reference) {
            plan.refs.push(reference);
        }
        if counted.insert(r.id.as_str()) {
            plan.bytes += r.size;
        }
    }
    plan
}

/// What a cleanup would do right now.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Analysis {
    pub containers: Vec<ContainerRow>,
    pub images: ImagePlan,
}

/// The stopped containers to remove and the images to remove after them. A container that
/// is about to go no longer counts as using its image; Docker still refuses to remove an
/// image if the container turns out to stay.
pub fn analyze(inv: &Inventory, keep: &Keep, now: i64) -> Analysis {
    let stale = stale_containers(&inv.containers, now);
    let going: HashSet<&str> = stale.iter().map(|c| c.id.as_str()).collect();
    let used: HashSet<String> = inv
        .containers
        .iter()
        .filter(|c| !going.contains(c.id.as_str()))
        .map(|c| c.image_id.clone())
        .collect();
    Analysis {
        containers: stale.into_iter().cloned().collect(),
        images: plan_images(&inv.images, &used, keep, now),
    }
}

/// How often the scheduled cleanup runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Every {
    Daily,
    Weekly,
}

impl Every {
    pub fn as_str(self) -> &'static str {
        match self {
            Every::Daily => "daily",
            Every::Weekly => "weekly",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "daily" => Some(Every::Daily),
            "weekly" => Some(Every::Weekly),
            _ => None,
        }
    }

    /// The first run strictly after `after` (unix seconds): every day, or every Sunday,
    /// at `hour` UTC.
    pub fn next_after(self, hour: u8, after: i64) -> Option<i64> {
        let expr = match self {
            Every::Daily => format!("0 {hour} * * *"),
            Every::Weekly => format!("0 {hour} * * 0"),
        };
        let cron = crate::cron::Cron::parse(&expr).ok()?;
        crate::cron::next_run(&cron, crate::cron::Zone::UTC, after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_767_225_600;

    fn id(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn row(c: char, repo: &str, tag: &str, digest: &str, size: u64) -> ImageRow {
        ImageRow {
            id: id(c),
            repo: repo.into(),
            tag: tag.into(),
            digest: digest.into(),
            size,
            created_at: Some(NOW - 5 * MIN_AGE_SECS),
        }
    }

    fn d(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    fn keep() -> Keep {
        Keep {
            app_repos: HashSet::from(["ghcr.io/acme/web".to_owned()]),
            rollback: HashSet::from([("ghcr.io/acme/web".to_owned(), d('b'))]),
        }
    }

    #[test]
    fn sizes_are_decimal_and_the_percent_is_ignored() {
        assert_eq!(parse_size("0B"), Some(0));
        assert_eq!(parse_size("13.5kB"), Some(13_500));
        assert_eq!(parse_size("1.2GB"), Some(1_200_000_000));
        assert_eq!(parse_size("45.3MB (91%)"), Some(45_300_000));
        assert_eq!(parse_size("2TB"), Some(2_000_000_000_000));
        for bad in ["", "GB", "12", "1.2XB", "-3MB", "NaNMB"] {
            assert_eq!(parse_size(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn system_df_is_read_and_totalled() {
        let out = "Images\t12\t4\t3.2GB\t2.1GB (65%)\n\
                   Containers\t6\t4\t12.3kB\t0B (0%)\n\
                   Local Volumes\t3\t2\t800MB\t200MB (25%)\n\
                   Build Cache\t40\t0\t1.5GB\t1.5GB\n\
                   garbage line\n";
        let rows = parse_system_df(out);
        assert_eq!(rows.len(), 4);
        assert_eq!(
            df_row(&rows, "Build Cache").map(|r| r.reclaimable),
            Some(1_500_000_000)
        );
        assert_eq!(
            df_row(&rows, "Images").map(|r| (r.total, r.active)),
            Some((12, 4))
        );
        assert_eq!(
            df_total(&rows),
            3_200_000_000 + 12_300 + 800_000_000 + 1_500_000_000
        );
        assert_eq!(freed(10, 4), 6);
        assert_eq!(freed(4, 10), 0);
    }

    #[test]
    fn disk_use_is_read_from_the_last_df_line() {
        let out = "Filesystem 1024-blocks Used Available Capacity Mounted on\n\
                   /dev/sda1 100000 90000 10000 90% /\n";
        let pct = parse_disk_used_pct(out).unwrap();
        assert!((pct - 90.0).abs() < 0.01);
        assert_eq!(parse_disk_used_pct("nothing useful"), None);
    }

    #[test]
    fn image_rows_are_read_and_odd_ones_dropped() {
        let line = |id: &str, repo: &str, tag: &str, dg: &str, size: &str| {
            format!("{id}\t{repo}\t{tag}\t{dg}\t{size}\t2026-01-01 00:00:00 +0000 UTC\n")
        };
        let mut out = String::new();
        out += &line(&id('a'), "ghcr.io/acme/web", "<none>", &d('b'), "120MB");
        out += &line(&id('c'), "<none>", "<none>", "<none>", "80MB");
        out += &line(&id('d'), "nginx", "1.27", "<none>", "190MB");
        out += &line("short", "nginx", "1", "<none>", "1MB");
        out += &line(&id('e'), "Bad Repo;rm", "x", "<none>", "1MB");
        out += &line(&id('f'), "nginx", "bad tag", "<none>", "1MB");
        out += &line(&id('f'), "nginx", "1", "sha256:zz", "1MB");
        let rows = parse_images(&out);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].created_at, Some(NOW));
        assert_eq!(
            ImageRow {
                created_at: None,
                ..rows[0].clone()
            },
            ImageRow {
                created_at: None,
                ..row('a', "ghcr.io/acme/web", "", &d('b'), 120_000_000)
            }
        );
        assert!(rows[1].repo.is_empty() && rows[1].tag.is_empty());
        assert_eq!(rows[2].tag, "1.27");
    }

    #[test]
    fn docker_times_become_unix_seconds() {
        assert_eq!(parse_docker_time("2026-01-01T00:00:00Z"), Some(NOW));
        assert_eq!(
            parse_docker_time("2026-01-01T00:01:05.123456789Z"),
            Some(NOW + 65)
        );
        assert_eq!(parse_docker_time("0001-01-01T00:00:00Z"), None);
        assert_eq!(parse_docker_time("yesterday"), None);
        assert_eq!(parse_docker_time("2026-13-01T00:00:00Z"), None);
    }

    fn container(n: u8, state: &str, managed: bool, age: Option<i64>) -> ContainerRow {
        ContainerRow {
            id: format!("{n:064x}"),
            name: format!("c{n}"),
            state: state.into(),
            image_id: id('a'),
            managed,
            finished_at: age.map(|a| NOW - a),
        }
    }

    #[test]
    fn container_lines_are_read() {
        let good = format!(
            "{}|/web-1|exited|{}|true|2026-01-01T00:00:00Z",
            "a".repeat(64),
            id('a')
        );
        let never = format!(
            "{}|/odd|created|{}||0001-01-01T00:00:00Z",
            "b".repeat(64),
            id('a')
        );
        let bad_name = format!(
            "{}|/x;y|exited|{}||2026-01-01T00:00:00Z",
            "c".repeat(64),
            id('a')
        );
        let short = "abc|/web|exited|x||".to_owned();
        let rows = parse_containers(&[good, never, bad_name, short].join("\n"));
        assert_eq!(rows.len(), 2);
        assert!(rows[0].managed && rows[0].name == "web-1" && rows[0].finished_at == Some(NOW));
        assert!(!rows[1].managed && rows[1].finished_at.is_none());
    }

    #[test]
    fn only_old_stopped_containers_of_others_are_chosen() {
        let day = MIN_AGE_SECS;
        let all = [
            container(1, "exited", false, Some(2 * day)),
            container(2, "exited", false, Some(day - 1)),
            container(3, "exited", true, Some(9 * day)),
            container(4, "running", false, Some(9 * day)),
            container(5, "created", false, None),
            container(6, "dead", false, Some(day)),
        ];
        let names: Vec<_> = stale_containers(&all, NOW)
            .iter()
            .map(|c| c.name.clone())
            .collect();
        assert_eq!(names, ["c1", "c6"]);
    }

    #[test]
    fn the_image_of_a_container_about_to_go_becomes_removable() {
        let old = container(1, "exited", false, Some(2 * MIN_AGE_SECS));
        let running = ContainerRow {
            image_id: id('d'),
            ..container(2, "running", false, None)
        };
        let inv = Inventory {
            containers: vec![old.clone(), running],
            images: vec![row('a', "", "", "", 40), row('d', "", "", "", 90)],
            ..Inventory::default()
        };
        let a = analyze(&inv, &keep(), NOW);
        assert_eq!(a.containers, [old]);
        // `a` is only used by the stopped container; `d` by the running one.
        assert_eq!(a.images.refs, [id('a')]);
    }

    #[test]
    fn the_schedule_is_daily_or_every_sunday_at_the_hour() {
        assert_eq!(Every::Daily.next_after(3, NOW), Some(NOW + 3 * 3600));
        assert_eq!(
            Every::Daily.next_after(3, NOW + 3 * 3600),
            Some(NOW + 27 * 3600)
        );
        // 2026-01-04 is the first Sunday.
        assert_eq!(
            Every::Weekly.next_after(3, NOW),
            Some(NOW + 3 * 86_400 + 3 * 3600)
        );
        assert_eq!(Every::parse("weekly"), Some(Every::Weekly));
        assert_eq!(Every::parse("hourly"), None);
        assert_eq!(Every::parse(Every::Daily.as_str()), Some(Every::Daily));
    }

    #[test]
    fn volumes_are_listed_by_valid_name_only() {
        assert_eq!(
            parse_volumes("data-2\ndata-1\n\n-bad\nx y\ndata-1\n"),
            ["data-1", "data-2"]
        );
    }

    #[test]
    fn an_image_in_use_is_never_chosen() {
        let rows = [row('a', "", "", "", 10)];
        let used = HashSet::from([id('a')]);
        assert!(plan_images(&rows, &used, &keep(), NOW).refs.is_empty());
    }

    #[test]
    fn rollback_and_pinned_digests_are_never_chosen() {
        // `b` is in the rollback set; `c` is an older version of the same app.
        let rows = [
            row('a', "ghcr.io/acme/web", "", &d('b'), 100),
            row('c', "ghcr.io/acme/web", "", &d('c'), 70),
        ];
        let plan = plan_images(&rows, &HashSet::new(), &keep(), NOW);
        assert_eq!(plan.refs, [format!("ghcr.io/acme/web@{}", d('c'))]);
        assert_eq!(plan.bytes, 70);
    }

    #[test]
    fn a_shared_image_is_protected_when_any_of_its_rows_is_kept() {
        // The same image id has a kept digest row and an unkept tag row.
        let rows = [
            row('a', "ghcr.io/acme/web", "", &d('b'), 100),
            row('a', "ghcr.io/acme/web", "old", "", 100),
        ];
        assert!(
            plan_images(&rows, &HashSet::new(), &keep(), NOW)
                .refs
                .is_empty()
        );
    }

    #[test]
    fn unrelated_images_are_left_alone_and_leftovers_go() {
        let rows = [
            row('a', "postgres", "16", "", 400),
            row('b', "", "", "", 50),
            row('c', "ghcr.io/acme/web", "ci-1", "", 60),
            row('d', "ghcr.io/acme/web", "", "", 30),
        ];
        let plan = plan_images(&rows, &HashSet::new(), &keep(), NOW);
        // the digest-less row of an app repo with no tag has no reference to remove
        assert_eq!(plan.refs, [id('b'), "ghcr.io/acme/web:ci-1".to_owned()]);
        assert_eq!(plan.bytes, 110);
    }

    #[test]
    fn a_young_image_or_one_with_no_readable_age_is_kept() {
        let mut young = row('b', "", "", "", 50);
        young.created_at = Some(NOW - 60);
        let mut unknown = row('c', "", "", "", 50);
        unknown.created_at = None;
        let plan = plan_images(&[young, unknown], &HashSet::new(), &keep(), NOW);
        assert!(plan.refs.is_empty());
    }

    #[test]
    fn the_created_time_honours_its_zone() {
        assert_eq!(parse_created_at("2026-01-01 00:00:00 +0000 UTC"), Some(NOW));
        assert_eq!(parse_created_at("2026-01-01 02:00:00 +0200 EET"), Some(NOW));
        assert_eq!(parse_created_at("2025-12-31 19:00:00 -0500 EST"), Some(NOW));
        assert_eq!(parse_created_at("2026-01-01 00:00:00"), None);
        assert_eq!(parse_created_at("soon"), None);
    }

    #[test]
    fn the_inventory_script_output_is_split_into_its_parts() {
        let out = format!(
            "@@df\nImages\t2\t1\t1GB\t500MB (50%)\n@@disk\n/dev/sda1 100 80 20 80% /\n\
             @@ctr\n{}|/web|exited|{}|true|2026-01-01T00:00:00Z\n@@img\n{}\tnginx\t1\t<none>\t10MB\t2026-01-01 00:00:00 +0000 UTC\n\
             @@vol\nold-data\n@@end\n",
            "a".repeat(64),
            id('a'),
            id('b')
        );
        let inv = parse_inventory(&out);
        assert_eq!(inv.df.len(), 1);
        assert_eq!(inv.disk_used_pct.map(|p| p.round() as i32), Some(80));
        assert_eq!(inv.containers.len(), 1);
        assert_eq!(inv.images.len(), 1);
        assert_eq!(inv.volumes, ["old-data"]);
        assert_eq!(parse_inventory(""), Inventory::default());
    }

    #[test]
    fn removal_output_is_counted() {
        let ids = format!(
            "{}\n{}\nError response from daemon: no\n",
            "a".repeat(64),
            "b".repeat(12)
        );
        assert_eq!(count_removed_containers(&ids), 2);
        let rmi = format!("Untagged: nginx:1\nDeleted: {}\nError: conflict\n", id('a'));
        assert_eq!(count_deleted_images(&rmi), 1);
    }

    #[test]
    fn two_rows_of_one_image_count_its_size_once() {
        let rows = [
            row('c', "ghcr.io/acme/web", "ci-1", "", 60),
            row('c', "ghcr.io/acme/web", "ci-2", "", 60),
        ];
        let plan = plan_images(&rows, &HashSet::new(), &keep(), NOW);
        assert_eq!(plan.refs.len(), 2);
        assert_eq!(plan.bytes, 60);
    }
}
