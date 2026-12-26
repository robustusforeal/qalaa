//! The panel's own update, the parts that need no network and no database: reading the
//! release list, picking the release to offer, and the two small files the panel and the
//! host-side script `scripts/qalaa-self-update.sh` pass to each other (docs/self-update.md).
//!
//! The panel never replaces its own binary. It writes a request, the script (run by systemd
//! as root, not by the panel) checks it again, backs up the database, installs the release
//! and rolls back when the new version does not come up healthy.

#[cfg(feature = "db")]
pub mod store;

use std::cmp::Ordering;

use serde_json::Value;
use uuid::Uuid;

/// The version this panel runs.
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// Where the release list is read from unless `QALAA_UPDATE_URL` says otherwise.
pub const DEFAULT_RELEASES_URL: &str =
    "https://api.github.com/repos/robustusforeal/qalaa/releases?per_page=10";

/// Most characters of the release notes that are kept and shown.
pub const NOTES_LIMIT: usize = 8000;

/// Result codes the script writes. Each has a text in the catalogs.
pub const RESULT_CODES: [&str; 14] = [
    "ok",
    "backup_failed",
    "download_failed",
    "checksum_missing",
    "checksum_mismatch",
    "cosign_missing",
    "signature_mismatch",
    "unpack_failed",
    "install_failed",
    "health_failed_rolled_back",
    "health_failed_rollback_failed",
    "not_newer",
    "request_invalid",
    "busy",
];

/// Whether the check is on, and the address it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Off,
    Url(String),
}

/// `QALAA_UPDATE_URL`: unset or blank gives the default, `off` turns the check off, anything
/// else must be an https address.
pub fn source_from(raw: Option<&str>) -> Result<Source, &'static str> {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(Source::Url(DEFAULT_RELEASES_URL.to_owned()));
    };
    if raw.eq_ignore_ascii_case("off") {
        return Ok(Source::Off);
    }
    let plain = raw.chars().all(|c| c.is_ascii_graphic());
    if raw.starts_with("https://") && raw.len() <= 300 && plain {
        Ok(Source::Url(raw.to_owned()))
    } else {
        Err("QALAA_UPDATE_URL must be an https address or off")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Ident {
    Num(u64),
    Text(String),
}

/// A semantic version without build metadata: `1.2.3` or `1.2.3-rc.1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Vec<Ident>,
}

impl Version {
    /// Reads `0.1.0`, `v0.1.0` and `v0.1.0-alpha.1`. Anything else is refused, so a tag
    /// that passes is safe to put in a file name and a URL.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.strip_prefix('v').unwrap_or(s);
        if s.is_empty() || s.len() > 64 {
            return None;
        }
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (s, None),
        };
        let mut nums = core.split('.');
        let mut part = || -> Option<u64> {
            let n = nums.next()?;
            let digits = !n.is_empty() && n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| n.parse().ok()).flatten()
        };
        let parsed = [part()?, part()?, part()?];
        if nums.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(p) => p
                .split('.')
                .map(|id| {
                    let ok = !id.is_empty()
                        && id.len() <= 32
                        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
                    if !ok {
                        None
                    } else if id.bytes().all(|b| b.is_ascii_digit()) {
                        id.parse().ok().map(Ident::Num)
                    } else {
                        Some(Ident::Text(id.to_owned()))
                    }
                })
                .collect::<Option<Vec<_>>>()?,
        };
        Some(Self { core: parsed, pre })
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core.cmp(&other.core).then_with(|| {
            match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                // A release is newer than its own pre-releases.
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// True when `candidate` is a newer version than `current`. Unreadable versions are never newer.
pub fn is_newer(current: &str, candidate: &str) -> bool {
    match (Version::parse(current), Version::parse(candidate)) {
        (Some(c), Some(n)) => n > c,
        _ => false,
    }
}

/// The release archive of the running platform and its checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// The tag as published, `v0.1.0`.
    pub tag: String,
    /// The version without the `v`.
    pub version: String,
    pub prerelease: bool,
    pub published: String,
    /// The release notes, cut to `NOTES_LIMIT` characters. Plain text: escape it on output.
    pub notes: String,
    /// `None` when the release has no archive for this platform or no checksum for it.
    pub asset: Option<Asset>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct BadList;

/// The archive name of a version on a platform (`x86_64` or `aarch64`).
pub fn asset_name(version: &str, arch: &str) -> String {
    format!("qalaa-{version}-linux-{arch}.tar.gz")
}

fn sha_of(digest: &str) -> Option<String> {
    let hex = digest.strip_prefix("sha256:")?;
    let ok = hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    ok.then(|| hex.to_owned())
}

fn release_of(v: &Value, arch: &str) -> Option<Release> {
    if v.get("draft").and_then(Value::as_bool) != Some(false) {
        return None;
    }
    let tag = v.get("tag_name")?.as_str()?;
    Version::parse(tag)?;
    let version = tag.strip_prefix('v').unwrap_or(tag).to_owned();
    let want = asset_name(&version, arch);
    let asset = v
        .get("assets")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .find(|a| a.get("name").and_then(Value::as_str) == Some(want.as_str()))
        })
        .and_then(|a| sha_of(a.get("digest")?.as_str()?))
        .map(|sha256| Asset { name: want, sha256 });
    let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default();
    Some(Release {
        tag: tag.to_owned(),
        version,
        prerelease: v.get("prerelease").and_then(Value::as_bool) == Some(true),
        published: text("published_at").chars().take(10).collect(),
        notes: text("body").chars().take(NOTES_LIMIT).collect(),
        asset,
    })
}

/// The highest version in the GitHub release list that may be offered: no drafts, and no
/// pre-release unless `prereleases` is true. `Ok(None)` when the list holds nothing fit.
pub fn pick_release(
    list: &[u8],
    prereleases: bool,
    arch: &str,
) -> Result<Option<Release>, BadList> {
    let value: Value = serde_json::from_slice(list).map_err(|_| BadList)?;
    let items = value.as_array().ok_or(BadList)?;
    Ok(items
        .iter()
        .filter_map(|v| release_of(v, arch))
        .filter(|r| prereleases || !r.prerelease)
        .filter_map(|r| Version::parse(&r.tag).map(|v| (v, r)))
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, r)| r))
}

/// What the panel hands to the script. Built only from a release that has an archive for
/// this platform and a checksum, so every field has passed the checks above.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: Uuid,
    pub tag: String,
    pub version: String,
    pub asset: String,
    pub sha256: String,
}

impl Request {
    pub fn for_release(id: Uuid, r: &Release) -> Option<Self> {
        let a = r.asset.as_ref()?;
        Some(Self {
            id,
            tag: r.tag.clone(),
            version: r.version.clone(),
            asset: a.name.clone(),
            sha256: a.sha256.clone(),
        })
    }

    /// The file text: one `key=value` per line, which the script reads without any parser.
    pub fn render(&self) -> String {
        format!(
            "id={}\ntag={}\nversion={}\nasset={}\nsha256={}\n",
            self.id, self.tag, self.version, self.asset, self.sha256
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Succeeded,
    Failed,
    RolledBack,
}

impl Status {
    /// The catalog key of the status.
    pub fn key(self) -> &'static str {
        match self {
            Status::Succeeded => "update.status.succeeded",
            Status::Failed => "update.status.failed",
            Status::RolledBack => "update.status.rolled_back",
        }
    }
}

/// What the script wrote when it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub id: Uuid,
    pub status: Status,
    pub version: String,
    pub code: String,
    /// The database dump taken before the update; empty when none was made.
    pub backup: String,
    /// `verified` or `not_checked`; empty when the run stopped before the signature step.
    pub signature: String,
    pub finished: String,
}

/// Reads the script's result file. Anything that does not fit is `None`, and a code the
/// panel does not know is shown as `unknown`.
pub fn parse_result(text: &str) -> Option<Outcome> {
    let (mut id, mut status, mut version) = (None, None, None);
    let (mut code, mut backup, mut finished) = (String::new(), String::new(), String::new());
    let mut signature = String::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "id" => id = Uuid::parse_str(v).ok(),
            "status" => {
                status = match v {
                    "succeeded" => Some(Status::Succeeded),
                    "failed" => Some(Status::Failed),
                    "rolled_back" => Some(Status::RolledBack),
                    _ => None,
                }
            }
            "version" => version = Version::parse(v).map(|_| v.to_owned()),
            "code" => code = v.to_owned(),
            "backup" => backup = v.chars().filter(|c| !c.is_control()).take(300).collect(),
            "signature" if matches!(v, "verified" | "not_checked") => v.clone_into(&mut signature),
            "finished" => finished = v.chars().filter(char::is_ascii_graphic).take(32).collect(),
            _ => {}
        }
    }
    if !RESULT_CODES.contains(&code.as_str()) {
        "unknown".clone_into(&mut code);
    }
    Some(Outcome {
        id: id?,
        status: status?,
        version: version?,
        code,
        backup,
        signature,
        finished,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn list(items: &str) -> Vec<u8> {
        format!("[{items}]").into_bytes()
    }

    fn rel(tag: &str, pre: bool, draft: bool, asset: Option<&str>) -> String {
        let assets = asset.map_or_else(String::new, |n| {
            format!(r#"{{"name":"{n}","digest":"sha256:{SHA}"}}"#)
        });
        format!(
            r#"{{"tag_name":"{tag}","prerelease":{pre},"draft":{draft},"published_at":"2026-12-01T10:00:00Z","body":"notes of {tag}","assets":[{assets}]}}"#
        )
    }

    #[test]
    fn versions_order_like_semver() {
        let order = [
            "0.1.0-alpha.1",
            "0.1.0-alpha.2",
            "0.1.0-alpha.10",
            "0.1.0-beta",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.1",
            "0.2.0",
            "1.0.0",
        ];
        for pair in order.windows(2) {
            assert!(is_newer(pair[0], pair[1]), "{} < {}", pair[0], pair[1]);
            assert!(!is_newer(pair[1], pair[0]), "{} > {}", pair[1], pair[0]);
        }
        assert!(!is_newer("0.1.0", "v0.1.0"), "equal is not newer");
        assert!(is_newer("0.1.0", "v0.1.1"));
    }

    #[test]
    fn only_clean_versions_are_read() {
        for bad in [
            "",
            "v",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "a.b.c",
            "1.2.3-",
            "1.2.3-a..b",
            "1.2.3+b",
            "1.2.3-a b",
            "../1.0.0",
            "1.2.3/x",
            "-1.0.0",
            "1.2.3;ls",
        ] {
            assert!(Version::parse(bad).is_none(), "{bad:?}");
            assert!(!is_newer("0.0.1", bad), "{bad:?}");
        }
        assert!(Version::parse("v10.20.30-rc.1").is_some());
    }

    #[test]
    fn the_source_is_the_default_off_or_an_https_address() {
        let default = Source::Url(DEFAULT_RELEASES_URL.to_owned());
        assert_eq!(source_from(None), Ok(default.clone()));
        assert_eq!(source_from(Some("  ")), Ok(default));
        assert_eq!(source_from(Some("OFF")), Ok(Source::Off));
        assert_eq!(
            source_from(Some("https://example.org/releases")),
            Ok(Source::Url("https://example.org/releases".into()))
        );
        for bad in [
            "http://example.org/x",
            "ftp://x",
            "example.org",
            "https://a b",
            "file:///etc/passwd",
        ] {
            assert!(source_from(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_highest_stable_release_is_offered_and_drafts_never() {
        let a = asset_name("0.3.0", "x86_64");
        let body = list(
            &[
                rel("v0.2.0", false, false, None),
                rel("v0.3.0", false, false, Some(a.as_str())),
                rel("v0.4.0", false, true, None),
                rel("v0.5.0-rc.1", true, false, None),
            ]
            .join(","),
        );
        let got = pick_release(&body, false, "x86_64").unwrap().unwrap();
        assert_eq!(
            (got.tag.as_str(), got.version.as_str()),
            ("v0.3.0", "0.3.0")
        );
        assert_eq!(
            got.asset,
            Some(Asset {
                name: a,
                sha256: SHA.to_owned()
            })
        );
        assert_eq!(got.published, "2026-12-01");
        assert_eq!(got.notes, "notes of v0.3.0");
    }

    #[test]
    fn a_pre_release_is_offered_only_on_request() {
        let body = list(
            &[
                rel("v0.2.0", false, false, None),
                rel("v0.3.0-rc.1", true, false, None),
            ]
            .join(","),
        );
        let stable = pick_release(&body, false, "x86_64").unwrap().unwrap();
        assert_eq!(stable.tag, "v0.2.0");
        let any = pick_release(&body, true, "x86_64").unwrap().unwrap();
        assert_eq!(any.tag, "v0.3.0-rc.1");
        assert!(any.prerelease);
    }

    #[test]
    fn a_release_without_an_archive_or_checksum_for_this_platform_has_no_asset() {
        let other = asset_name("0.3.0", "aarch64");
        let body = list(&rel("v0.3.0", false, false, Some(other.as_str())));
        let got = pick_release(&body, false, "x86_64").unwrap().unwrap();
        assert!(got.asset.is_none());
        let no_sha = br#"[{"tag_name":"v0.3.0","draft":false,"prerelease":false,"assets":[{"name":"qalaa-0.3.0-linux-x86_64.tar.gz"}]}]"#;
        assert!(
            pick_release(no_sha, false, "x86_64")
                .unwrap()
                .unwrap()
                .asset
                .is_none()
        );
        let bad_sha = br#"[{"tag_name":"v0.3.0","draft":false,"prerelease":false,"assets":[{"name":"qalaa-0.3.0-linux-x86_64.tar.gz","digest":"sha256:XYZ"}]}]"#;
        assert!(
            pick_release(bad_sha, false, "x86_64")
                .unwrap()
                .unwrap()
                .asset
                .is_none()
        );
    }

    #[test]
    fn hostile_tags_and_lists_are_dropped() {
        let body = list(
            &[
                rel("v1.0.0;rm -rf", false, false, None),
                rel("../../x", false, false, None),
            ]
            .join(","),
        );
        assert_eq!(pick_release(&body, true, "x86_64"), Ok(None));
        assert_eq!(pick_release(b"not json", true, "x86_64"), Err(BadList));
        assert_eq!(pick_release(b"{}", true, "x86_64"), Err(BadList));
        assert_eq!(pick_release(b"[]", true, "x86_64"), Ok(None));
    }

    #[test]
    fn long_notes_are_cut() {
        let long = "x".repeat(NOTES_LIMIT + 50);
        let item =
            format!(r#"{{"tag_name":"v0.3.0","draft":false,"prerelease":false,"body":"{long}"}}"#);
        let got = pick_release(&list(&item), false, "x86_64")
            .unwrap()
            .unwrap();
        assert_eq!(got.notes.chars().count(), NOTES_LIMIT);
    }

    #[test]
    fn a_request_is_built_only_from_a_release_with_an_asset_and_is_plain_lines() {
        let a = asset_name("0.3.0", "x86_64");
        let body = list(&rel("v0.3.0", false, false, Some(a.as_str())));
        let r = pick_release(&body, false, "x86_64").unwrap().unwrap();
        let id = Uuid::nil();
        let req = Request::for_release(id, &r).unwrap();
        assert_eq!(
            req.render(),
            format!("id={id}\ntag=v0.3.0\nversion=0.3.0\nasset={a}\nsha256={SHA}\n")
        );
        let bare = Release { asset: None, ..r };
        assert!(Request::for_release(id, &bare).is_none());
    }

    #[test]
    fn the_result_file_is_read_strictly() {
        let id = Uuid::new_v4();
        let text = format!(
            "id={id}\nstatus=rolled_back\nversion=0.3.0\ncode=health_failed_rolled_back\nbackup=/var/lib/qalaa/update/backups/x\nfinished=2026-12-18T10:00:00Z\nextra=1\n"
        );
        let o = parse_result(&text).unwrap();
        assert_eq!((o.id, o.status), (id, Status::RolledBack));
        assert_eq!(o.code, "health_failed_rolled_back");
        assert_eq!(o.backup, "/var/lib/qalaa/update/backups/x");
        let odd = format!("id={id}\nstatus=succeeded\nversion=0.3.0\ncode=whatever\n");
        assert_eq!(parse_result(&odd).unwrap().code, "unknown");
        let signed = |v: &str| {
            parse_result(&format!("{text}signature={v}\n"))
                .unwrap()
                .signature
        };
        assert_eq!(signed("not_checked"), "not_checked");
        assert_eq!(signed("<b>"), "");
        for bad in [
            String::new(),
            "status=succeeded\nversion=0.3.0\n".to_owned(),
            format!("id={id}\nstatus=maybe\nversion=0.3.0\n"),
            format!("id={id}\nstatus=failed\nversion=x\n"),
            "id=nope\nstatus=failed\nversion=0.3.0\n".to_owned(),
        ] {
            assert!(parse_result(&bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn every_result_code_and_status_has_a_text_in_both_catalogs() {
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        let mut keys: Vec<String> = RESULT_CODES
            .iter()
            .map(|c| format!("update.code.{c}"))
            .collect();
        keys.push("update.code.unknown".to_owned());
        keys.extend(
            [Status::Succeeded, Status::Failed, Status::RolledBack]
                .iter()
                .map(|s| s.key().to_owned()),
        );
        for k in keys {
            assert!(ar.contains_key(&k) && en.contains_key(&k), "{k}");
        }
    }
}
