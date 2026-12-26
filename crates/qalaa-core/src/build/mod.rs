//! Validated value types for builds. Everything that can reach a shell command on the
//! builder is parsed here first, so the SSH layer only sees values that passed an
//! allow-list. Errors are i18n keys. No database and no I/O in this module.

pub mod flow;
pub mod source;
#[cfg(feature = "db")]
pub mod store;

use std::fmt::Write as _;

use serde::Deserialize;

use crate::deploy::Digest;
use crate::limits::{MAX_HOOK_BODY, within_size};

/// Every i18n key a validator in this module can return. A test checks each one exists.
pub const ERROR_KEYS: &[&str] = &[
    "builds.invalid.repo",
    "builds.invalid.branch",
    "builds.invalid.path",
    "builds.invalid.key",
    "builds.invalid.secret",
    "builds.invalid.checks",
    "builds.invalid.timeout",
    "builds.invalid.migration",
    "builds.invalid.dbimage",
    "builds.invalid.builder",
    "builds.invalid.plan",
    "registries.invalid.host",
    "registries.invalid.user",
    "registries.invalid.password",
];

pub const MAX_CHECKS: usize = 10;
pub const MAX_COMMAND: usize = 500;
pub const MIN_TIMEOUT: u32 = 10;
pub const MAX_TIMEOUT: u32 = 3600;
pub const DEFAULT_TIMEOUT: u32 = 600;
pub const DEFAULT_DB_IMAGE: &str = "postgres:16-alpine";

fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.starts_with(|c: char| c.is_ascii_alphanumeric())
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn path_ok(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('-')
        && !p.contains("..")
        && !p.contains("//")
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/~+-".contains(c))
}

/// Where the code is cloned from. Only three shapes are accepted: `https://host/path`,
/// `ssh://user@host[:port]/path` and `user@host:path`. No credentials in the URL (the
/// deploy key is the credential), no `file:` or `ext::` transports, no option-like start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoUrl(String);

impl RepoUrl {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        const ERR: &str = "builds.invalid.repo";
        if s.len() > 300 || s.is_empty() {
            return Err(ERR);
        }
        let ok = if let Some(rest) = s.strip_prefix("https://") {
            // The authority has no '@': a URL with a password would end up in the log.
            let (auth, path) = rest.split_once('/').ok_or(ERR)?;
            let (host, port) = auth
                .split_once(':')
                .map_or((auth, None), |(h, p)| (h, Some(p)));
            host_ok(host)
                && port.is_none_or(|p| {
                    !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())
                })
                && path_ok(path)
        } else if let Some(rest) = s.strip_prefix("ssh://") {
            let (auth, path) = rest.split_once('/').ok_or(ERR)?;
            let (user, hostport) = auth.split_once('@').ok_or(ERR)?;
            let (host, port) = hostport
                .split_once(':')
                .map_or((hostport, None), |(h, p)| (h, Some(p)));
            user_ok(user)
                && host_ok(host)
                && port.is_none_or(|p| {
                    !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())
                })
                && path_ok(path)
        } else {
            // user@host:path
            let (user, rest) = s.split_once('@').ok_or(ERR)?;
            let (host, path) = rest.split_once(':').ok_or(ERR)?;
            user_ok(user) && host_ok(host) && path_ok(path) && !path.starts_with('/')
        };
        if ok { Ok(Self(s.to_owned())) } else { Err(ERR) }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn user_ok(u: &str) -> bool {
    (1..=64).contains(&u.len())
        && u.starts_with(|c: char| c.is_ascii_alphanumeric())
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// A folder or file inside the repository, for the build context and the Dockerfile.
/// Empty means "the default". Relative only: no leading `/` or `-`, no `..`, no `//`, and
/// only plain characters. The value is quoted again when it is put in a script.
pub fn parse_repo_path(s: &str) -> Result<String, &'static str> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() <= MAX_REPO_PATH && !s.starts_with('/') && path_ok(s) {
        Ok(s.to_owned())
    } else {
        Err("builds.invalid.path")
    }
}

pub const MAX_REPO_PATH: usize = 200;

/// A branch name made of plain characters, as git would accept it and the shell would
/// not treat specially.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch(String);

impl Branch {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let ok = (1..=200).contains(&s.len())
            && s.starts_with(|c: char| c.is_ascii_alphanumeric())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
            && !s.contains("..")
            && !s.contains("//")
            && !s.ends_with('/')
            && !s.ends_with('.')
            && !s.ends_with(".lock");
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err("builds.invalid.branch")
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Pull and merge request heads are fetched by their ref, not by a branch name. A preview
/// stores such a ref as its branch.
pub fn is_pull_ref(branch: &str) -> bool {
    branch.starts_with("refs/pull/") || branch.starts_with("refs/merge-requests/")
}

/// The refspec that fetches `branch` into a remote-tracking name.
pub fn fetch_refspec(branch: &Branch) -> String {
    let b = branch.as_str();
    if is_pull_ref(b) {
        format!("+{b}:refs/remotes/origin/preview")
    } else {
        format!("+refs/heads/{b}:refs/remotes/origin/{b}")
    }
}

/// A full git commit id: 40 lowercase hex characters (64 for SHA-256 repositories).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSha(String);

impl CommitSha {
    pub fn parse(s: &str) -> Option<Self> {
        let ok =
            matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        ok.then(|| Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn is_all_zero(&self) -> bool {
        self.0.bytes().all(|b| b == b'0')
    }
}

/// A single shell command line that runs inside a container. It is user-chosen on
/// purpose, so only its shape is checked: one line, printable, bounded.
pub fn validate_command(c: &str, key: &'static str) -> Result<String, &'static str> {
    let c = c.trim();
    if c.is_empty() || c.chars().count() > MAX_COMMAND || c.chars().any(char::is_control) {
        return Err(key);
    }
    Ok(c.to_owned())
}

/// One command per line, blank lines skipped.
pub fn parse_checks(text: &str) -> Result<Vec<String>, &'static str> {
    let out = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| validate_command(l, "builds.invalid.checks"))
        .collect::<Result<Vec<_>, _>>()?;
    if out.len() > MAX_CHECKS {
        return Err("builds.invalid.checks");
    }
    Ok(out)
}

pub fn parse_timeout(s: &str) -> Result<u32, &'static str> {
    s.trim()
        .parse::<u32>()
        .ok()
        .filter(|t| (MIN_TIMEOUT..=MAX_TIMEOUT).contains(t))
        .ok_or("builds.invalid.timeout")
}

/// `name[:tag]` for the throwaway database image, with an optional registry host and path.
/// A digest is accepted too. Nothing that starts with `-` and no shell characters.
pub fn parse_db_image(s: &str) -> Result<String, &'static str> {
    let ok = (1..=200).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._/:@-".contains(c))
        && !s.contains("..")
        && !s.contains("//")
        && s.matches('@').count() <= 1;
    if ok {
        Ok(s.to_owned())
    } else {
        Err("builds.invalid.dbimage")
    }
}

/// The webhook secret: printable ASCII with no space, 16 to 256 characters.
pub fn validate_hook_secret(s: &str) -> Result<(), &'static str> {
    if (16..=256).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic()) {
        Ok(())
    } else {
        Err("builds.invalid.secret")
    }
}

const KEY_BEGIN: &str = concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----");
const KEY_END: &str = concat!("-----END OPENSSH ", "PRIVATE KEY-----");

/// An OpenSSH private key in PEM form. Returns it with LF line ends and one trailing
/// newline, which is what `ssh -i` needs.
pub fn normalize_deploy_key(s: &str) -> Result<String, &'static str> {
    let t = s.replace("\r\n", "\n");
    let t = t.trim();
    let body_ok = t.len() <= 8192
        && t.starts_with(KEY_BEGIN)
        && t.ends_with(KEY_END)
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=- \n".contains(c));
    if body_ok {
        Ok(format!("{t}\n"))
    } else {
        Err("builds.invalid.key")
    }
}

/// Lowercase `host[:port]` of a registry.
pub fn parse_registry_host(s: &str) -> Result<String, &'static str> {
    let h = s.trim().to_ascii_lowercase();
    let (host, port) = h
        .split_once(':')
        .map_or((h.as_str(), None), |(a, b)| (a, Some(b)));
    let ok = host_ok(host)
        && port
            .is_none_or(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));
    if ok {
        Ok(h)
    } else {
        Err("registries.invalid.host")
    }
}

pub fn validate_registry_user(s: &str) -> Result<(), &'static str> {
    if (1..=256).contains(&s.len()) && !s.chars().any(char::is_control) {
        Ok(())
    } else {
        Err("registries.invalid.user")
    }
}

pub fn validate_registry_password(s: &str) -> Result<(), &'static str> {
    if (1..=1024).contains(&s.len()) && !s.chars().any(char::is_control) {
        Ok(())
    } else {
        Err("registries.invalid.password")
    }
}

/// The host part of an image repository: the first segment when it looks like a host
/// (has a dot or a port, or is `localhost`), which is how Docker reads it too.
pub fn registry_host_of(repo: &str) -> Option<&str> {
    let first = repo.split('/').next()?;
    (repo.contains('/') && (first.contains('.') || first.contains(':') || first == "localhost"))
        .then_some(first)
}

// ---- webhook payload -------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum PushDecision {
    Build(CommitSha),
    /// A push to some other branch, or to a tag.
    OtherBranch,
    /// The branch was deleted: there is nothing to build.
    Deleted,
    Invalid,
}

#[derive(Deserialize)]
struct PushPayload {
    #[serde(rename = "ref")]
    git_ref: Option<String>,
    after: Option<String>,
    #[serde(default)]
    deleted: bool,
}

/// Reads a GitHub style push payload and decides whether it asks for a build of `branch`.
pub fn decide_push(body: &[u8], branch: &Branch) -> PushDecision {
    // The body is already authenticated by its HMAC.
    let Some(body) = within_size(body, MAX_HOOK_BODY) else {
        return PushDecision::Invalid;
    };
    let Ok(p) = serde_json::from_slice::<PushPayload>(body) else {
        return PushDecision::Invalid;
    };
    let (Some(git_ref), Some(after)) = (p.git_ref, p.after) else {
        return PushDecision::Invalid;
    };
    if git_ref != format!("refs/heads/{}", branch.as_str()) {
        return PushDecision::OtherBranch;
    }
    let Some(sha) = CommitSha::parse(&after) else {
        return PushDecision::Invalid;
    };
    if p.deleted || sha.is_all_zero() {
        return PushDecision::Deleted;
    }
    PushDecision::Build(sha)
}

// ---- push output -----------------------------------------------------------

/// The digest `docker push` reports, from a line such as `v1: digest: sha256:... size: 1234`.
/// The last such line wins.
pub fn parse_pushed_digest(output: &str) -> Option<Digest> {
    output
        .lines()
        .filter_map(|l| {
            let rest = l.split("digest: ").nth(1)?;
            let word = rest.split_whitespace().next()?;
            Digest::parse(word).ok()
        })
        .next_back()
}

// ---- log buffer ------------------------------------------------------------

/// Most bytes kept of a build log. The newest output is kept.
pub const MAX_LOG_BYTES: usize = 64 * 1024;

/// A size-capped build log that blanks known secret values.
pub struct LogBuf {
    text: String,
    redact: Vec<String>,
}

impl LogBuf {
    /// Values shorter than 3 characters are not blanked: it would wreck the log.
    pub fn new(secrets: &[&str]) -> Self {
        Self {
            text: String::new(),
            redact: secrets
                .iter()
                .filter(|s| s.chars().count() >= 3)
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }

    pub fn section(&mut self, title: &str, output: &str) {
        let mut chunk = output.to_owned();
        for s in &self.redact {
            chunk = chunk.replace(s.as_str(), "[redacted]");
        }
        let _ = writeln!(self.text, "== {title} ==");
        self.text.push_str(chunk.trim_end());
        self.text.push('\n');
        if self.text.len() > MAX_LOG_BYTES {
            let mut cut = self.text.len() - MAX_LOG_BYTES;
            while !self.text.is_char_boundary(cut) {
                cut += 1;
            }
            self.text = self.text.split_off(cut);
        }
    }

    pub fn into_string(self) -> String {
        self.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    #[test]
    fn a_pull_ref_is_fetched_by_ref_and_a_branch_as_before() {
        let b = |s: &str| Branch::parse(s).unwrap();
        assert_eq!(
            fetch_refspec(&b("main")),
            "+refs/heads/main:refs/remotes/origin/main"
        );
        assert_eq!(
            fetch_refspec(&b("refs/pull/12/head")),
            "+refs/pull/12/head:refs/remotes/origin/preview"
        );
        assert!(is_pull_ref("refs/merge-requests/7/head"));
        assert!(!is_pull_ref("feature/refs/pull/1"));
    }

    #[test]
    fn repo_urls_accept_three_shapes_and_refuse_everything_else() {
        for ok in [
            "https://github.com/acme/web.git",
            "https://git.example.com:8443/team/app",
            "ssh://git@github.com/acme/web.git",
            "ssh://git@host.example:2222/acme/web",
            "git@github.com:acme/web.git",
        ] {
            assert!(RepoUrl::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "http://github.com/acme/web",
            "file:///etc/passwd",
            "ext::sh -c id",
            "https://user:pw@github.com/acme/web",
            "https://github.com/a b",
            "https://github.com/a;id",
            "https://github.com/$(id)",
            "https://github.com/`id`",
            "https://github.com/../x",
            "-oProxyCommand=id",
            "git@github.com:-x/y",
            "git@github.com:/abs",
            "ssh://github.com/acme/web",
            "https://host:/x",
            "https://host:99999999/x",
            "https://github.com/a\nb",
            "https://github.com/a'b",
        ] {
            assert_eq!(RepoUrl::parse(bad), Err("builds.invalid.repo"), "{bad:?}");
        }
    }

    #[test]
    fn branches_are_plain() {
        for ok in ["main", "release/1.2", "feat_x-y.z"] {
            assert!(Branch::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "-x", "a b", "a;b", "a..b", "a//b", "a/", "a.lock", "a$(id)", "a\nb", "a~1",
            "a@{1}", "a:b",
        ] {
            assert_eq!(Branch::parse(bad), Err("builds.invalid.branch"), "{bad:?}");
        }
    }

    #[test]
    fn repo_paths_are_relative_and_plain() {
        assert_eq!(parse_repo_path(""), Ok(String::new()));
        assert_eq!(parse_repo_path("  "), Ok(String::new()));
        for ok in [
            ".",
            "app",
            "docker/Dockerfile.prod",
            "services/web/",
            " svc/api ",
            "a_b-c+d/e~f",
        ] {
            assert_eq!(parse_repo_path(ok), Ok(ok.trim().to_owned()), "{ok}");
        }
        for bad in [
            "..",
            "../x",
            "a/../b",
            "/etc/passwd",
            "-f/x",
            "a//b",
            "a b",
            "a;id",
            "a$(id)",
            "a`id`",
            "a'b",
            "a\"b",
            "a\nb",
            "a|b",
            "a&b",
            "a*",
            "a\\b",
            "\u{627}",
            &"a".repeat(MAX_REPO_PATH + 1),
        ] {
            assert_eq!(parse_repo_path(bad), Err("builds.invalid.path"), "{bad:?}");
        }
        assert!(parse_repo_path(&"a".repeat(MAX_REPO_PATH)).is_ok());
    }

    #[test]
    fn commit_sha_is_lowercase_hex_of_a_full_length() {
        let good = "0123456789abcdef0123456789abcdef01234567";
        assert!(CommitSha::parse(good).is_some());
        assert!(CommitSha::parse(&"a".repeat(64)).is_some());
        for bad in [
            "",
            "abc",
            &good.to_uppercase(),
            &format!("{good}0"),
            &good[..39],
            "0123456789abcdef0123456789abcdef0123456; id",
        ] {
            assert!(CommitSha::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn checks_are_single_lines_and_bounded() {
        assert_eq!(
            parse_checks("npm test\n\n  cargo test  \n").unwrap(),
            ["npm test", "cargo test"]
        );
        assert!(parse_checks("").unwrap().is_empty());
        assert!(parse_checks(&"x\n".repeat(11)).is_err());
        assert!(parse_checks(&"x".repeat(501)).is_err());
        assert!(parse_checks("a\u{0}b").is_err());
        assert!(parse_checks("a\u{1b}[0m").is_err());
        assert!(validate_command("  ", "builds.invalid.migration").is_err());
    }

    #[test]
    fn timeouts_and_db_images() {
        assert_eq!(parse_timeout(" 600 "), Ok(600));
        for bad in ["9", "3601", "-1", "x", ""] {
            assert!(parse_timeout(bad).is_err(), "{bad:?}");
        }
        for ok in ["postgres:16-alpine", "ghcr.io/acme/pg:16", "postgres"] {
            assert!(parse_db_image(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "-v x", "a b", "a;b", "a$(id)", "A:1", "a//b", "a@b@c", "\u{627}",
        ] {
            assert!(parse_db_image(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn secrets_and_keys_are_validated() {
        assert!(validate_hook_secret(&"s".repeat(16)).is_ok());
        for bad in [
            "short",
            &"s".repeat(257),
            "has space in it here",
            "tab\there-here-here",
        ] {
            assert!(validate_hook_secret(bad).is_err(), "{bad:?}");
        }
        let key = format!("{KEY_BEGIN}\r\nAAAA+/==\r\n{KEY_END}");
        let n = normalize_deploy_key(&key).unwrap();
        assert!(n.ends_with("-----\n") && !n.contains('\r'));
        for bad in [
            "",
            &format!("{KEY_BEGIN}\nx\n"),
            "ssh-ed25519 AAAA",
            &format!("{KEY_BEGIN}\n$(id)\n{KEY_END}"),
            &format!("{KEY_BEGIN}\n{}\n{KEY_END}", "A".repeat(9000)),
        ] {
            assert!(normalize_deploy_key(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn registry_fields() {
        assert_eq!(parse_registry_host(" GHCR.io "), Ok("ghcr.io".to_owned()));
        assert_eq!(
            parse_registry_host("localhost:5000"),
            Ok("localhost:5000".to_owned())
        );
        for bad in ["", "a/b", "a b", "a;b", "https://x", "x:", "x:123456", "-x"] {
            assert!(parse_registry_host(bad).is_err(), "{bad:?}");
        }
        assert!(validate_registry_user("robot").is_ok());
        assert!(validate_registry_user("a\nb").is_err());
        assert!(validate_registry_password("p\nq").is_err());
        assert_eq!(registry_host_of("ghcr.io/acme/web"), Some("ghcr.io"));
        assert_eq!(
            registry_host_of("localhost:5000/web"),
            Some("localhost:5000")
        );
        assert_eq!(registry_host_of("acme/web"), None);
        assert_eq!(registry_host_of("nginx"), None);
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn main_branch() -> Branch {
        Branch::parse("main").unwrap()
    }

    #[test]
    fn push_to_the_configured_branch_builds_that_commit() {
        let body = format!(r#"{{"ref":"refs/heads/main","after":"{SHA}","deleted":false}}"#);
        assert_eq!(
            decide_push(body.as_bytes(), &main_branch()),
            PushDecision::Build(CommitSha::parse(SHA).unwrap())
        );
    }

    #[test]
    fn other_branches_tags_and_deletions_never_build() {
        let b = main_branch();
        let other = format!(r#"{{"ref":"refs/heads/dev","after":"{SHA}"}}"#);
        assert_eq!(decide_push(other.as_bytes(), &b), PushDecision::OtherBranch);
        let tag = format!(r#"{{"ref":"refs/tags/main","after":"{SHA}"}}"#);
        assert_eq!(decide_push(tag.as_bytes(), &b), PushDecision::OtherBranch);
        let prefix = format!(r#"{{"ref":"refs/heads/main2","after":"{SHA}"}}"#);
        assert_eq!(
            decide_push(prefix.as_bytes(), &b),
            PushDecision::OtherBranch
        );
        let deleted = format!(r#"{{"ref":"refs/heads/main","after":"{SHA}","deleted":true}}"#);
        assert_eq!(decide_push(deleted.as_bytes(), &b), PushDecision::Deleted);
        let zero = format!(
            r#"{{"ref":"refs/heads/main","after":"{}"}}"#,
            "0".repeat(40)
        );
        assert_eq!(decide_push(zero.as_bytes(), &b), PushDecision::Deleted);
    }

    #[test]
    fn malformed_payloads_are_invalid() {
        let b = main_branch();
        for body in [
            "",
            "not json",
            "{}",
            r#"{"ref":"refs/heads/main"}"#,
            r#"{"ref":"refs/heads/main","after":"xyz"}"#,
            r#"{"ref":"refs/heads/main","after":"0123456789ABCDEF0123456789ABCDEF01234567"}"#,
        ] {
            assert_eq!(
                decide_push(body.as_bytes(), &b),
                PushDecision::Invalid,
                "{body}"
            );
        }
    }

    #[test]
    fn a_push_over_the_size_limit_or_with_trailing_data_is_invalid() {
        let b = main_branch();
        let ok = format!(r#"{{"ref":"refs/heads/main","after":"{SHA}"}}"#);
        let padded = format!("{ok}{}", " ".repeat(MAX_HOOK_BODY - ok.len()));
        assert!(matches!(
            decide_push(padded.as_bytes(), &b),
            PushDecision::Build(_)
        ));
        for bad in [format!("{padded} "), format!("{ok}{ok}")] {
            assert_eq!(decide_push(bad.as_bytes(), &b), PushDecision::Invalid);
        }
    }

    #[test]
    fn pushed_digest_is_read_from_the_last_matching_line() {
        let d1 = format!("sha256:{}", "1".repeat(64));
        let d2 = format!("sha256:{}", "2".repeat(64));
        let out = format!("a: digest: {d1} size: 1\nmore\nb: digest: {d2} size: 2\n");
        assert_eq!(parse_pushed_digest(&out).unwrap().as_str(), d2);
        assert!(parse_pushed_digest("digest: sha256:short size: 1").is_none());
        assert!(parse_pushed_digest("nothing here").is_none());
    }

    #[test]
    fn log_is_capped_keeps_the_newest_text_and_blanks_secrets() {
        let mut log = LogBuf::new(&["hunter2-hunter2", "x"]);
        log.section("one", "login with hunter2-hunter2 ok x");
        let s = log.into_string();
        assert!(s.contains("[redacted]") && !s.contains("hunter2"));
        assert!(s.contains(" x"), "a one character value is left alone");

        let mut big = LogBuf::new(&[]);
        big.section("old", &"o".repeat(MAX_LOG_BYTES));
        big.section("new", "the end");
        let s = big.into_string();
        assert!(s.len() <= MAX_LOG_BYTES);
        assert!(s.ends_with("the end\n"));
    }

    #[test]
    fn every_error_key_is_translated() {
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for k in ERROR_KEYS {
            assert!(ar.contains_key(*k) && en.contains_key(*k), "{k}");
        }
    }
}
