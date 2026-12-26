//! Validated value types for deploying an app by image digest. Everything that can
//! reach a shell command on a managed server is parsed here first, so the SSH layer only
//! ever sees values that passed an allow-list. Errors are i18n keys.

#[cfg(feature = "db")]
pub mod flow;
pub mod gate;
#[cfg(feature = "db")]
pub mod gate_store;
#[cfg(feature = "db")]
pub mod reconcile;
#[cfg(feature = "db")]
pub mod rollout_store;

use uuid::Uuid;

/// Every i18n key a validator in this module can return. A test checks each one exists.
pub const ERROR_KEYS: &[&str] = &[
    "apps.invalid.name",
    "apps.invalid.repo",
    "apps.invalid.digest",
    "apps.invalid.port",
    "apps.invalid.health",
    "apps.invalid.health_timeout",
    "apps.invalid.health_expect",
    "apps.invalid.env",
];

const MAX_ENV_ENTRIES: usize = 100;
const MAX_ENV_VALUE: usize = 4096;

/// `sha256:` followed by 64 lowercase hex characters. Tags are refused on purpose: a tag
/// can move, a digest cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Digest(String);

impl Digest {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let ok = s.strip_prefix("sha256:").is_some_and(|h| {
            h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err("apps.invalid.digest")
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An image repository without tag or digest, such as `ghcr.io/acme/web`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRepo(String);

impl ImageRepo {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "._/:-".contains(c);
        let last = s.rsplit('/').next().unwrap_or("");
        let ok = (1..=255).contains(&s.len())
            && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && s.chars().all(allowed)
            && !s.contains("//")
            && !s.contains("..")
            && !s.ends_with('/')
            // A ':' in the last segment is a tag. A ':' earlier is a registry port.
            && !last.contains(':')
            && !last.is_empty();
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err("apps.invalid.repo")
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `repo@sha256:...`, the only form ever pulled or run.
    pub fn with_digest(&self, d: &Digest) -> String {
        format!("{}@{}", self.0, d.as_str())
    }
}

/// Lowercase letters, digits and `-`, starting with a letter, at most 40 characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppName(String);

impl AppName {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        let ok = (1..=40).contains(&s.len())
            && s.starts_with(|c: char| c.is_ascii_lowercase())
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err("apps.invalid.name")
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A container name that is unique per deployment.
    pub fn container_for(&self, deployment: Uuid) -> String {
        format!("qalaa-{}-{}", self.0, &deployment.simple().to_string()[..8])
    }
}

pub fn parse_port(s: &str) -> Result<u16, &'static str> {
    s.trim()
        .parse::<u16>()
        .ok()
        .filter(|p| *p >= 1)
        .ok_or("apps.invalid.port")
}

/// An absolute URL path for the health probe. Letters, digits and `/ . _ ~ -` only.
pub fn parse_health_path(s: &str) -> Result<String, &'static str> {
    let ok = (1..=200).contains(&s.len())
        && s.starts_with('/')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._~-".contains(c));
    if ok {
        Ok(s.to_owned())
    } else {
        Err("apps.invalid.health")
    }
}

/// Which HTTP statuses count as healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// 200-299 only.
    Ok2xx,
    /// 200-399: a redirect (a login page, a trailing slash) is still an answer.
    Ok2xx3xx,
}

impl Expect {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        match s {
            "2xx" => Ok(Self::Ok2xx),
            "2xx3xx" => Ok(Self::Ok2xx3xx),
            _ => Err("apps.invalid.health_expect"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok2xx => "2xx",
            Self::Ok2xx3xx => "2xx3xx",
        }
    }

    /// The decision itself. The probe script applies the same rule through
    /// `shell_pattern`, and a test keeps the two equal.
    pub fn accepts(self, status: u16) -> bool {
        match self {
            Self::Ok2xx => (200..300).contains(&status),
            Self::Ok2xx3xx => (200..400).contains(&status),
        }
    }

    /// A shell `case` pattern for the three-digit status curl prints.
    pub fn shell_pattern(self) -> &'static str {
        match self {
            Self::Ok2xx => "2??",
            Self::Ok2xx3xx => "2??|3??",
        }
    }
}

pub const HEALTH_TIMEOUT_MIN: u32 = 5;
pub const HEALTH_TIMEOUT_MAX: u32 = 600;

/// Seconds the new container gets to become healthy.
pub fn parse_health_timeout(s: &str) -> Result<u32, &'static str> {
    s.trim()
        .parse::<u32>()
        .ok()
        .filter(|n| (HEALTH_TIMEOUT_MIN..=HEALTH_TIMEOUT_MAX).contains(n))
        .ok_or("apps.invalid.health_timeout")
}

fn valid_env_key(k: &str) -> bool {
    (1..=128).contains(&k.len())
        && k.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Parses `KEY=value` lines. Blank lines and `#` comments are skipped. A value may hold
/// anything except a line break or a NUL, because the env file is one entry per line.
///
/// Not shell syntax: the text after the first `=` is kept verbatim, so quotes stay in the
/// value (`A="x y"` gives `"x y"` with its quotes), a leading `export ` is refused (the key
/// would hold a space) and a repeated key is refused.
pub fn parse_env(text: &str) -> Result<Vec<(String, String)>, &'static str> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or("apps.invalid.env")?;
        let k = k.trim();
        if !valid_env_key(k)
            || v.len() > MAX_ENV_VALUE
            || v.contains(['\0', '\r'])
            || out.iter().any(|(e, _)| e == k)
        {
            return Err("apps.invalid.env");
        }
        out.push((k.to_owned(), v.to_owned()));
    }
    if out.len() > MAX_ENV_ENTRIES {
        return Err("apps.invalid.env");
    }
    Ok(out)
}

/// What to run on the server. Built only from validated parts.
#[derive(Debug, Clone)]
pub struct ContainerSpec {
    pub name: String,
    /// `repo@sha256:...`
    pub image: String,
    pub env: Vec<(String, String)>,
    /// `docker run --memory` value from `limits::parse_memory`, empty = no limit.
    pub memory: String,
    /// `docker run --cpus` value from `limits::parse_cpus`, empty = no limit.
    pub cpus: String,
    /// Named volumes to mount, created before the container starts. Empty for most apps.
    pub mounts: Vec<crate::volumes::Mount>,
}

/// Where the health probe goes. The container has no published port, so the probe runs
/// on the host against the container address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthTarget {
    pub port: u16,
    pub path: String,
    pub expect: Expect,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    const GOOD: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn env(text: &str) -> Result<Vec<(String, String)>, &'static str> {
        parse_env(text)
    }

    fn pair(k: &str, v: &str) -> (String, String) {
        (k.to_owned(), v.to_owned())
    }

    #[test]
    fn parse_env_keeps_quotes_in_the_value() {
        assert_eq!(env("A=\"a b\""), Ok(vec![pair("A", "\"a b\"")]));
        assert_eq!(env("A='x'"), Ok(vec![pair("A", "'x'")]));
    }

    #[test]
    fn parse_env_refuses_a_leading_export() {
        assert_eq!(env("export A=1"), Err("apps.invalid.env"));
    }

    #[test]
    fn parse_env_splits_on_the_first_equals_only() {
        assert_eq!(env("A=b=c=="), Ok(vec![pair("A", "b=c==")]));
    }

    #[test]
    fn parse_env_allows_an_empty_value() {
        assert_eq!(env("A="), Ok(vec![pair("A", "")]));
    }

    #[test]
    fn parse_env_refuses_a_duplicate_key() {
        assert_eq!(env("A=1\nA=2"), Err("apps.invalid.env"));
    }

    #[test]
    fn parse_env_accepts_crlf_line_ends() {
        assert_eq!(
            env("A=1\r\nB=2\r\n"),
            Ok(vec![pair("A", "1"), pair("B", "2")])
        );
    }

    #[test]
    fn parse_env_value_limit_is_4096_bytes() {
        let ok = format!("A={}", "x".repeat(4096));
        let too_long = format!("A={}", "x".repeat(4097));
        assert!(env(&ok).is_ok());
        assert_eq!(env(&too_long), Err("apps.invalid.env"));
    }

    #[test]
    fn digest_accepts_only_sha256_and_64_lowercase_hex() {
        assert!(Digest::parse(GOOD).is_ok());
        for bad in [
            "latest",
            "v1.2.3",
            "sha256:abc",
            "sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            &GOOD.to_uppercase(),
            &format!("{GOOD}0"),
            &format!(" {GOOD}"),
            &format!("{GOOD}\n"),
            &format!("{GOOD}; rm -rf /"),
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg",
            "",
        ] {
            assert_eq!(Digest::parse(bad), Err("apps.invalid.digest"), "{bad:?}");
        }
    }

    #[test]
    fn repo_refuses_tags_digests_and_shell_characters() {
        for ok in [
            "ghcr.io/acme/web",
            "nginx",
            "localhost:5000/team/app",
            "a/b_c.d-e",
        ] {
            assert!(ImageRepo::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "nginx:latest",
            "ghcr.io/acme/web:1.0",
            "nginx@sha256:abc",
            "a b",
            "a;b",
            "a$(id)",
            "a`id`",
            "-v/x",
            "/abs",
            "a//b",
            "a/../b",
            "UPPER/case",
            "a/",
            "",
        ] {
            assert_eq!(ImageRepo::parse(bad), Err("apps.invalid.repo"), "{bad:?}");
        }
    }

    #[test]
    fn image_reference_is_repo_at_digest() {
        let r = ImageRepo::parse("ghcr.io/acme/web").unwrap();
        let d = Digest::parse(GOOD).unwrap();
        assert_eq!(r.with_digest(&d), format!("ghcr.io/acme/web@{GOOD}"));
    }

    #[test]
    fn app_name_and_container_name() {
        let n = AppName::parse("my-app2").unwrap();
        let id = Uuid::parse_str("a1b2c3d4-0000-4000-8000-000000000000").unwrap();
        assert_eq!(n.container_for(id), "qalaa-my-app2-a1b2c3d4");
        for bad in ["", "1a", "A", "a b", "a_b", "a;b", &"a".repeat(41)] {
            assert_eq!(AppName::parse(bad), Err("apps.invalid.name"), "{bad:?}");
        }
    }

    #[test]
    fn expect_decides_by_status_class() {
        for (code, only2, both) in [
            (199, false, false),
            (200, true, true),
            (204, true, true),
            (299, true, true),
            (301, false, true),
            (399, false, true),
            (400, false, false),
            (404, false, false),
            (503, false, false),
        ] {
            assert_eq!(Expect::Ok2xx.accepts(code), only2, "{code}");
            assert_eq!(Expect::Ok2xx3xx.accepts(code), both, "{code}");
        }
        for e in [Expect::Ok2xx, Expect::Ok2xx3xx] {
            assert_eq!(Expect::parse(e.as_str()), Ok(e));
        }
        assert_eq!(Expect::parse("any"), Err("apps.invalid.health_expect"));
        assert_eq!(Expect::Ok2xx.shell_pattern(), "2??");
        assert_eq!(Expect::Ok2xx3xx.shell_pattern(), "2??|3??");
    }

    #[test]
    fn health_timeout_is_bounded() {
        assert_eq!(parse_health_timeout(" 60 "), Ok(60));
        assert_eq!(parse_health_timeout("5"), Ok(5));
        assert_eq!(parse_health_timeout("600"), Ok(600));
        for bad in ["4", "601", "0", "-1", "", "abc", "1.5"] {
            assert_eq!(
                parse_health_timeout(bad),
                Err("apps.invalid.health_timeout"),
                "{bad}"
            );
        }
    }

    #[test]
    fn port_and_health_path() {
        assert_eq!(parse_port(" 8080 "), Ok(8080));
        for bad in ["0", "65536", "-1", "x", ""] {
            assert_eq!(parse_port(bad), Err("apps.invalid.port"));
        }
        assert!(parse_health_path("/healthz").is_ok());
        for bad in ["healthz", "/a b", "/a;b", "/a$(id)", "/a\"b", "/a?x=1", ""] {
            assert_eq!(
                parse_health_path(bad),
                Err("apps.invalid.health"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn env_parsing() {
        let e = parse_env("# c\nA=1\n\nB=two words\nC=a=b\r\nD=\n").unwrap();
        assert_eq!(
            e,
            [("A", "1"), ("B", "two words"), ("C", "a=b"), ("D", "")]
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
        for bad in [
            "NOEQUALS", "1A=x", "A B=x", "A=1\nA=2", "A;B=x", "=x", "A=\0",
        ] {
            assert_eq!(parse_env(bad), Err("apps.invalid.env"), "{bad:?}");
        }
        let many: String = (0..101).map(|i| format!("K{i}=v\n")).collect();
        assert!(parse_env(&many).is_err());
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
