//! The route file shared by the panel (which generates and writes it) and the proxy
//! (which reads, validates and hot-reloads it). Everything here is pure: no I/O.
//!
//! File format, canonical form: `{"version":N,"routes":[{"host":"a.example.com",
//! "upstream":"qalaa-web-1a2b:8080"}]}`. Routes are a list so a duplicate host is a
//! detectable error and not a silent overwrite.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Paths on the managed server, relative to the SSH user's home directory.
pub const CONFIG_PATH: &str = ".qalaa/proxy/routes.json";
pub const STATUS_PATH: &str = ".qalaa/proxy/status.json";
/// The sha256 of the route file the proxy is serving, written by the proxy itself.
pub const LOADED_PATH: &str = ".qalaa/proxy/loaded.sha256";

pub const MAX_ROUTES: usize = 1000;
pub const MAX_FILE_BYTES: usize = 1 << 20;

/// i18n keys the validators in this module can return.
pub const ERROR_KEYS: &[&str] = &[
    "domains.invalid.host",
    "access.invalid.cidr",
    "access.invalid.user",
    "access.invalid.password",
    "maintenance.invalid.message",
    "ratelimit.invalid.rps",
    "ratelimit.invalid.burst",
    "hsts.invalid.max_age",
    "redirect.invalid.target",
];

/// The max ages the panel offers for HSTS, in seconds: five minutes, a day, 30 days, a year.
/// A header is hard to undo once browsers have seen a long one, so the choice is a short list.
pub const HSTS_CHOICES: [u32; 4] = [300, 86_400, 2_592_000, 31_536_000];
/// The longest `max-age` a route file may carry.
pub const MAX_HSTS_AGE: u32 = 63_072_000;

/// From the form field: empty means off, anything else must be one of `HSTS_CHOICES`.
pub fn parse_hsts(s: &str) -> Result<Option<u32>, &'static str> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    match s.parse::<u32>() {
        Ok(n) if HSTS_CHOICES.contains(&n) && s.bytes().all(|b| b.is_ascii_digit()) => Ok(Some(n)),
        _ => Err("hsts.invalid.max_age"),
    }
}

pub const MAX_RATE_RPS: u32 = 10_000;
pub const MAX_RATE_BURST: u32 = 100_000;
pub const MAX_ALLOW_ENTRIES: usize = 100;
pub const MAX_MESSAGE_CHARS: usize = 500;
pub const MAX_USER_CHARS: usize = 64;

/// An address range: one IP (a /32 or /128) or a CIDR block. The stored address has its
/// host bits cleared, so equal ranges compare and print the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        const BAD: &str = "access.invalid.cidr";
        let (ip, prefix) = match s.split_once('/') {
            Some((ip, p)) => (ip, Some(p)),
            None => (s, None),
        };
        let mut addr: IpAddr = ip.parse().map_err(|_| BAD)?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        // A mapped block is stored as the plain v4 block, because `contains` turns every
        // client into v4 first. Below /96 it spans more than v4 can say, so it is refused.
        let mapped = match addr {
            IpAddr::V6(a) => a.to_ipv4_mapped(),
            IpAddr::V4(_) => None,
        };
        let mut prefix = match prefix {
            None => max,
            Some(p) if !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u8>().map_err(|_| BAD)?
            }
            Some(_) => return Err(BAD),
        };
        if prefix > max {
            return Err(BAD);
        }
        if let Some(v4) = mapped {
            prefix = prefix.checked_sub(96).ok_or(BAD)?;
            addr = IpAddr::V4(v4);
        }
        Ok(Self {
            addr: mask(addr, prefix),
            prefix,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // A v4 client on a dual-stack socket arrives as ::ffff:a.b.c.d.
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.addr.is_ipv4() && mask(ip, self.prefix) == self.addr
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V4((u32::from(a) & m).into())
        }
        IpAddr::V6(a) => {
            let m = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::V6((u128::from(a) & m).into())
        }
    }
}

impl TryFrom<String> for Cidr {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<Cidr> for String {
    fn from(c: Cidr) -> String {
        format!("{}/{}", c.addr, c.prefix)
    }
}

/// Splits on commas, spaces and line breaks. Any bad entry refuses the whole list, so a
/// typo can never silently widen or narrow who gets in. Empty text is an empty list.
pub fn parse_cidr_list(text: &str) -> Result<Vec<Cidr>, &'static str> {
    let list = text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|p| !p.is_empty())
        .map(Cidr::parse)
        .collect::<Result<Vec<_>, _>>()?;
    if list.len() > MAX_ALLOW_ENTRIES {
        return Err("access.invalid.cidr");
    }
    Ok(list)
}

/// The list as editable text, one range per line.
pub fn cidr_list_text(list: &[Cidr]) -> String {
    list.iter()
        .map(|c| String::from(*c))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Basic auth of one domain. Only an Argon2 hash is stored, never the password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BasicAuth {
    pub user: String,
    pub hash: String,
}

pub fn valid_auth_user(u: &str) -> bool {
    (1..=MAX_USER_CHARS).contains(&u.len())
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c))
}

/// Maintenance mode of an app. The proxy answers 503 for every client outside `allow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Maintenance {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<Cidr>,
}

pub fn parse_maintenance_message(s: &str) -> Result<String, &'static str> {
    let s = s.trim();
    if s.chars().count() > MAX_MESSAGE_CHARS || s.contains('\0') {
        return Err("maintenance.invalid.message");
    }
    Ok(s.to_owned())
}

/// Requests per second one client address may make to a domain, as a token bucket:
/// `rps` tokens are added per second up to `burst`, and each request takes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    pub rps: u32,
    pub burst: u32,
}

impl RateLimit {
    pub fn is_valid(&self) -> bool {
        (1..=MAX_RATE_RPS).contains(&self.rps) && (1..=MAX_RATE_BURST).contains(&self.burst)
    }
}

/// From the two form fields. An empty rate means no limit (the burst is then ignored);
/// an empty burst means "as many as one second of requests".
pub fn parse_rate_limit(rps: &str, burst: &str) -> Result<Option<RateLimit>, &'static str> {
    let (rps, burst) = (rps.trim(), burst.trim());
    if rps.is_empty() {
        return Ok(None);
    }
    let number = |s: &str, max: u32, key: &'static str| match s.parse::<u32>() {
        Ok(n) if (1..=max).contains(&n) && s.bytes().all(|b| b.is_ascii_digit()) => Ok(n),
        _ => Err(key),
    };
    let rps = number(rps, MAX_RATE_RPS, "ratelimit.invalid.rps")?;
    let burst = if burst.is_empty() {
        rps
    } else {
        number(burst, MAX_RATE_BURST, "ratelimit.invalid.burst")?
    };
    Ok(Some(RateLimit { rps, burst }))
}

/// Who may reach a domain, and how fast. The default (all empty) is the open behaviour
/// of before.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Access {
    pub auth: Option<BasicAuth>,
    pub allow: Vec<Cidr>,
    pub maintenance: Option<Maintenance>,
    pub rate: Option<RateLimit>,
    /// Clients refused with 403 whatever else is configured.
    pub block: Vec<Cidr>,
    /// `Strict-Transport-Security` max age in seconds, added to HTTPS responses.
    pub hsts: Option<u32>,
    /// Another configured host this one answers 301 to, with the same path and query.
    pub redirect: Option<String>,
    /// Not an access rule, but like them it is per route and unset for most.
    pub canary: Option<Canary>,
}

/// A DNS name the proxy may serve: lowercase, at least two labels, never an IP.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hostname(String);

impl Hostname {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        const BAD: &str = "domains.invalid.host";
        let h = s.to_ascii_lowercase();
        let labels: Vec<&str> = h.split('.').collect();
        let label_ok = |l: &&str| {
            (1..=63).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        };
        // A last label without a letter is a number: "1.2.3.4" must not pass as a name.
        let tld_has_letter = labels
            .last()
            .is_some_and(|l| l.bytes().any(|b| b.is_ascii_lowercase()));
        let ok =
            h.len() <= 253 && labels.len() >= 2 && labels.iter().all(label_ok) && tld_has_letter;
        if ok { Ok(Self(h)) } else { Err(BAD) }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Hostname {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<Hostname> for String {
    fn from(h: Hostname) -> String {
        h.0
    }
}

/// `container:port`, resolved by name on the shared Docker network.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Upstream {
    container: String,
    port: u16,
}

impl Upstream {
    pub fn new(container: &str, port: u16) -> Result<Self, &'static str> {
        let ok = (1..=128).contains(&container.len())
            && container.starts_with(|c: char| c.is_ascii_alphanumeric())
            && container
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
            && port != 0;
        if ok {
            Ok(Self {
                container: container.to_owned(),
                port,
            })
        } else {
            Err("invalid upstream")
        }
    }

    pub fn container(&self) -> &str {
        &self.container
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// `container:port`, ready for name resolution.
    pub fn addr(&self) -> String {
        format!("{}:{}", self.container, self.port)
    }
}

impl TryFrom<String> for Upstream {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        let (c, p) = s.rsplit_once(':').ok_or("invalid upstream")?;
        let port = p.parse::<u16>().map_err(|_| "invalid upstream")?;
        Self::new(c, port)
    }
}

impl From<Upstream> for String {
    fn from(u: Upstream) -> String {
        u.addr()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    #[serde(with = "host_serde")]
    pub host: Hostname,
    #[serde(with = "upstream_serde")]
    pub upstream: Upstream,
    /// Everything below is left out of the file when unset, so a route without access
    /// rules keeps exactly the bytes (and sha256) it had before these existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<BasicAuth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<Cidr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<Maintenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<RateLimit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub block: Vec<Cidr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hsts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary: Option<Canary>,
}

/// A second version of the app that takes part of the requests during a gradual rollout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Canary {
    #[serde(with = "upstream_serde")]
    pub upstream: Upstream,
    /// 1 to 99.
    pub percent: u8,
    /// The same client address keeps reaching the same version.
    pub sticky: bool,
}

mod host_serde {
    use super::Hostname;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(h: &Hostname, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(h.as_str())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Hostname, D::Error> {
        let s = String::deserialize(d)?;
        Hostname::parse(&s).map_err(serde::de::Error::custom)
    }
}

mod upstream_serde {
    use super::Upstream;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(u: &Upstream, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&u.addr())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Upstream, D::Error> {
        let s = String::deserialize(d)?;
        Upstream::try_from(s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("route file is larger than {MAX_FILE_BYTES} bytes")]
    TooLarge,
    #[error("route file is not valid: {0}")]
    Json(String),
    #[error("version must be 1 or higher")]
    BadVersion,
    #[error("more than {MAX_ROUTES} routes")]
    TooMany,
    #[error("host appears twice: {0}")]
    Duplicate(String),
    #[error("invalid entry: {0}")]
    Entry(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub version: u64,
    pub routes: Vec<Route>,
}

/// One row the panel generates a route from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    pub host: String,
    pub container: String,
    pub port: u16,
    pub access: Access,
}

impl RouteConfig {
    /// Parses and validates. Anything wrong is an error, so a caller keeping the old
    /// config on `Err` can never end up with half of a new one.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        if text.len() > MAX_FILE_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let c: RouteConfig =
            serde_json::from_str(text).map_err(|e| ConfigError::Json(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version == 0 {
            return Err(ConfigError::BadVersion);
        }
        if self.routes.len() > MAX_ROUTES {
            return Err(ConfigError::TooMany);
        }
        let mut seen = HashSet::new();
        let by_host: HashMap<&str, &Route> =
            self.routes.iter().map(|r| (r.host.as_str(), r)).collect();
        for r in &self.routes {
            if !seen.insert(r.host.as_str()) {
                return Err(ConfigError::Duplicate(r.host.as_str().to_owned()));
            }
            // A redirect goes to another configured host that does not redirect itself, so
            // neither a loop nor a chain can form.
            let redirect_ok = r.redirect.as_deref().is_none_or(|t| {
                t != r.host.as_str() && by_host.get(t).is_some_and(|x| x.redirect.is_none())
            });
            if !redirect_ok || r.hsts.is_some_and(|n| !(1..=MAX_HSTS_AGE).contains(&n)) {
                return Err(ConfigError::Entry(r.host.as_str().to_owned()));
            }
            let auth_ok = r
                .auth
                .as_ref()
                .is_none_or(|a| valid_auth_user(&a.user) && a.hash.starts_with("$argon2"));
            let rate_ok = r.rate.is_none_or(|l| l.is_valid());
            let canary_ok = r
                .canary
                .as_ref()
                .is_none_or(|c| (1..=99).contains(&c.percent));
            if !auth_ok
                || !canary_ok
                || !rate_ok
                || r.allow.len() > MAX_ALLOW_ENTRIES
                || r.block.len() > MAX_ALLOW_ENTRIES
            {
                return Err(ConfigError::Entry(r.host.as_str().to_owned()));
            }
        }
        Ok(())
    }

    /// Builds the config for `version` from entries, in any order.
    pub fn generate(version: u64, entries: &[RouteEntry]) -> Result<Self, ConfigError> {
        let mut routes = Vec::with_capacity(entries.len());
        for e in entries {
            let host = Hostname::parse(&e.host).map_err(|k| ConfigError::Entry(k.to_owned()))?;
            let upstream = Upstream::new(&e.container, e.port)
                .map_err(|k| ConfigError::Entry(k.to_owned()))?;
            routes.push(Route {
                host,
                upstream,
                auth: e.access.auth.clone(),
                allow: e.access.allow.clone(),
                maintenance: e.access.maintenance.clone(),
                rate: e.access.rate,
                block: e.access.block.clone(),
                hsts: e.access.hsts,
                redirect: e.access.redirect.clone(),
                canary: e.access.canary.clone(),
            });
        }
        routes.sort_by(|a, b| a.host.cmp(&b.host));
        let c = Self { version, routes };
        c.validate()?;
        // The proxy refuses a larger file and keeps its old routes, so never write one.
        if c.render().len() > MAX_FILE_BYTES {
            return Err(ConfigError::TooLarge);
        }
        Ok(c)
    }

    /// Canonical JSON: sorted by host, compact. The same routes and version always give
    /// the same bytes, so the sha256 is a stable fingerprint for drift checks.
    pub fn render(&self) -> String {
        let mut c = self.clone();
        c.routes.sort_by(|a, b| a.host.cmp(&b.host));
        // Serializing plain strings and numbers cannot fail.
        serde_json::to_string(&c).unwrap_or_default()
    }

    /// True when both configs route the same hosts to the same upstreams, version aside.
    pub fn same_routes(&self, other: &Self) -> bool {
        let sorted = |c: &Self| {
            let mut r = c.routes.clone();
            r.sort_by(|a, b| a.host.cmp(&b.host));
            r
        };
        sorted(self) == sorted(other)
    }
}

pub fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drift {
    InSync,
    /// The file on the server differs from what the panel applied.
    Drifted,
    /// No file on the server.
    Missing,
}

pub fn drift(expected_sha256: &str, on_server: Option<&str>) -> Drift {
    match on_server {
        None => Drift::Missing,
        Some(text) if sha256_hex(text) == expected_sha256 => Drift::InSync,
        Some(_) => Drift::Drifted,
    }
}

/// Written by the proxy next to the route file and read by the panel for the cert column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertState {
    Valid,
    Pending,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertStatus {
    pub host: String,
    pub state: CertState,
    /// The leaf certificate's notBefore, seconds since the Unix epoch.
    pub issued_at: Option<u64>,
    /// The leaf certificate's notAfter, seconds since the Unix epoch. Missing in a status file
    /// written before this field existed.
    #[serde(default)]
    pub expires_at: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProxyStatus {
    pub config_version: u64,
    pub certs: Vec<CertStatus>,
}

impl ProxyStatus {
    pub fn parse(text: &str) -> Option<Self> {
        serde_json::from_str(text).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    fn entry(h: &str, c: &str, p: u16) -> RouteEntry {
        RouteEntry {
            host: h.into(),
            container: c.into(),
            port: p,
            access: Access::default(),
        }
    }

    #[test]
    fn hostnames_must_be_fqdn_and_never_ips() {
        for ok in [
            "app.example.com",
            "A.Example.COM",
            "a-b.c1.io",
            "xn--bcher-kva.de",
        ] {
            assert!(Hostname::parse(ok).is_ok(), "{ok}");
        }
        assert_eq!(
            Hostname::parse("A.Example.COM").unwrap().as_str(),
            "a.example.com"
        );
        for bad in [
            "",
            "localhost",
            "example",
            "1.2.3.4",
            "999.999.999.999",
            "::1",
            "[::1]",
            "a..b.com",
            ".a.com",
            "a.com.",
            "-a.com",
            "a-.com",
            "a b.com",
            "a_b.com",
            "a.com/x",
            "a.com:80",
            "user@a.com",
            "bücher.de",
            "a.123",
        ] {
            assert_eq!(Hostname::parse(bad), Err("domains.invalid.host"), "{bad:?}");
        }
        assert!(Hostname::parse(&format!("{}.com", "a".repeat(64))).is_err());
        let long = format!("{}.com", vec!["a".repeat(60); 5].join("."));
        assert!(Hostname::parse(&long).is_err(), "over 253 bytes");
    }

    #[test]
    fn parse_accepts_a_good_file() {
        let c = RouteConfig::parse(
            r#"{"version":3,"routes":[{"host":"a.example.com","upstream":"web-1:8080"}]}"#,
        )
        .unwrap();
        assert_eq!(c.version, 3);
        assert_eq!(c.routes[0].upstream.addr(), "web-1:8080");
    }

    #[test]
    fn parse_rejects_every_kind_of_bad_file() {
        let route = r#"{"host":"a.example.com","upstream":"web-1:8080"}"#;
        let cases = [
            "".to_owned(),
            "not json".to_owned(),
            r#"{"routes":[]}"#.to_owned(),
            r#"{"version":0,"routes":[]}"#.to_owned(),
            r#"{"version":-1,"routes":[]}"#.to_owned(),
            r#"{"version":"1","routes":[]}"#.to_owned(),
            r#"{"version":1,"routes":[],"extra":1}"#.to_owned(),
            format!(r#"{{"version":1,"routes":[{route},{route}]}}"#),
            r#"{"version":1,"routes":[{"host":"1.2.3.4","upstream":"web:80"}]}"#.to_owned(),
            r#"{"version":1,"routes":[{"host":"a.example.com","upstream":"web"}]}"#.to_owned(),
            r#"{"version":1,"routes":[{"host":"a.example.com","upstream":"web:0"}]}"#.to_owned(),
            r#"{"version":1,"routes":[{"host":"a.example.com","upstream":"we b:80"}]}"#.to_owned(),
            r#"{"version":1,"routes":[{"host":"a.example.com","upstream":"http://x:80"}]}"#
                .to_owned(),
        ];
        for c in cases {
            assert!(RouteConfig::parse(&c).is_err(), "{c}");
        }
        assert!(matches!(
            RouteConfig::parse(&format!(r#"{{"version":1,"routes":[{route},{route}]}}"#)),
            Err(ConfigError::Duplicate(h)) if h == "a.example.com"
        ));
        assert_eq!(
            RouteConfig::parse(r#"{"version":0,"routes":[]}"#),
            Err(ConfigError::BadVersion)
        );
        assert_eq!(
            RouteConfig::parse(&" ".repeat(MAX_FILE_BYTES + 1)),
            Err(ConfigError::TooLarge)
        );
    }

    #[test]
    fn generation_is_deterministic_and_order_independent() {
        let a = RouteConfig::generate(
            7,
            &[
                entry("b.example.com", "web-2", 80),
                entry("a.example.com", "web-1", 8080),
            ],
        )
        .unwrap();
        let b = RouteConfig::generate(
            7,
            &[
                entry("a.example.com", "web-1", 8080),
                entry("b.example.com", "web-2", 80),
            ],
        )
        .unwrap();
        assert_eq!(a.render(), b.render());
        assert_eq!(sha256_hex(&a.render()), sha256_hex(&b.render()));
        assert_eq!(
            a.render(),
            r#"{"version":7,"routes":[{"host":"a.example.com","upstream":"web-1:8080"},{"host":"b.example.com","upstream":"web-2:80"}]}"#
        );
        // The version is part of the fingerprint, the routes alone are not.
        let c = RouteConfig::generate(
            8,
            &[
                entry("a.example.com", "web-1", 8080),
                entry("b.example.com", "web-2", 80),
            ],
        )
        .unwrap();
        assert_ne!(sha256_hex(&a.render()), sha256_hex(&c.render()));
        assert!(a.same_routes(&c));
        // What was rendered parses back to the same config.
        assert_eq!(RouteConfig::parse(&a.render()).unwrap(), a);
    }

    #[test]
    fn generation_refuses_duplicates_and_bad_entries() {
        let dup = [
            entry("a.example.com", "x", 1),
            entry("A.example.com", "y", 2),
        ];
        assert!(matches!(
            RouteConfig::generate(1, &dup),
            Err(ConfigError::Duplicate(_))
        ));
        assert!(RouteConfig::generate(1, &[entry("1.2.3.4", "x", 1)]).is_err());
        assert!(RouteConfig::generate(1, &[entry("a.example.com", "x y", 1)]).is_err());
        assert!(RouteConfig::generate(0, &[]).is_err());
    }

    #[test]
    fn sha256_matches_a_known_vector() {
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn drift_detection() {
        let text = RouteConfig::generate(1, &[entry("a.example.com", "x", 80)])
            .unwrap()
            .render();
        let sha = sha256_hex(&text);
        assert_eq!(drift(&sha, Some(&text)), Drift::InSync);
        assert_eq!(drift(&sha, Some(&format!("{text} "))), Drift::Drifted);
        assert_eq!(drift(&sha, Some("")), Drift::Drifted);
        assert_eq!(drift(&sha, None), Drift::Missing);
    }

    #[test]
    fn status_file_round_trips_and_garbage_is_none() {
        let s = ProxyStatus {
            config_version: 4,
            certs: vec![CertStatus {
                host: "a.example.com".into(),
                state: CertState::Pending,
                issued_at: None,
                expires_at: Some(1_800_000_000),
                error: Some("rate limited".into()),
            }],
        };
        let text = serde_json::to_string(&s).unwrap();
        assert_eq!(ProxyStatus::parse(&text), Some(s));
        // A file written before `expires_at` existed still parses.
        let old = ProxyStatus::parse(
            r#"{"config_version":1,"certs":[{"host":"a.b","state":"valid","issued_at":5,"error":null}]}"#,
        )
        .unwrap();
        assert_eq!(old.certs[0].expires_at, None);
        assert_eq!(ProxyStatus::parse("{"), None);
        assert_eq!(
            ProxyStatus::parse(
                r#"{"config_version":1,"certs":[{"host":"a.b","state":"weird","issued_at":null,"error":null}]}"#
            ),
            None
        );
    }

    #[test]
    fn cidr_parses_masks_and_matches() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let c = Cidr::parse("10.1.2.3/8").unwrap();
        assert_eq!(String::from(c), "10.0.0.0/8");
        assert!(c.contains(ip("10.255.0.1")) && !c.contains(ip("11.0.0.1")));
        let one = Cidr::parse("203.0.113.7").unwrap();
        assert_eq!(String::from(one), "203.0.113.7/32");
        assert!(one.contains(ip("203.0.113.7")) && !one.contains(ip("203.0.113.8")));
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(ip("2001:db8:ffff::1")) && !v6.contains(ip("2001:db9::1")));
        assert!(!v6.contains(ip("10.0.0.1")), "families never mix");
        // A v4 client seen through a dual-stack socket still matches its v4 range.
        assert!(c.contains(ip("::ffff:10.0.0.9")));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("8.8.8.8")));
        for bad in [
            "",
            "10.0.0.0/33",
            "::/129",
            "10.0.0/8",
            "10.0.0.0/",
            "10.0.0.0/-1",
            "10.0.0.0/8/8",
            "example.com",
            "10.0.0.0/ 8",
            "300.1.1.1",
            "10.0.0.0/+8",
            "10.0.0.0/08x",
        ] {
            assert_eq!(Cidr::parse(bad), Err("access.invalid.cidr"), "{bad:?}");
        }
    }

    #[test]
    fn a_mapped_block_becomes_the_plain_v4_block() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let block = Cidr::parse("::ffff:10.0.0.0/104").unwrap();
        assert_eq!(String::from(block), "10.0.0.0/8");
        assert!(block.contains(ip("10.1.2.3")) && block.contains(ip("::ffff:10.1.2.3")));
        assert!(!block.contains(ip("11.0.0.1")));
        let one = Cidr::parse("::ffff:203.0.113.7").unwrap();
        assert_eq!(String::from(one), "203.0.113.7/32");
        assert!(one.contains(ip("203.0.113.7")));
        // Below /96 the block spans more than IPv4 can express.
        assert_eq!(
            Cidr::parse("::ffff:10.0.0.0/80"),
            Err("access.invalid.cidr")
        );
    }

    #[test]
    fn a_list_with_one_bad_entry_is_refused_whole() {
        assert_eq!(parse_cidr_list(" \n ,").unwrap(), vec![]);
        let l = parse_cidr_list("10.0.0.0/8, 192.168.1.5\n2001:db8::1").unwrap();
        assert_eq!(l.len(), 3);
        assert_eq!(
            cidr_list_text(&l),
            "10.0.0.0/8\n192.168.1.5/32\n2001:db8::1/128"
        );
        assert!(parse_cidr_list("10.0.0.0/8 nope").is_err());
        let many = (0..=MAX_ALLOW_ENTRIES)
            .map(|i| format!("10.0.{i}.0/24"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(parse_cidr_list(&many).is_err());
    }

    #[test]
    fn access_rules_round_trip_and_unset_ones_leave_no_bytes() {
        let mut e = entry("a.example.com", "web-1", 80);
        let plain = RouteConfig::generate(1, std::slice::from_ref(&e))
            .unwrap()
            .render();
        assert!(!plain.contains("auth") && !plain.contains("allow") && !plain.contains("maint"));
        e.access = Access {
            canary: None,
            auth: Some(BasicAuth {
                user: "ops".into(),
                hash: "$argon2id$v=19$x".into(),
            }),
            allow: parse_cidr_list("10.0.0.0/8").unwrap(),
            maintenance: Some(Maintenance {
                message: "back soon".into(),
                allow: parse_cidr_list("192.0.2.1").unwrap(),
            }),
            rate: Some(RateLimit { rps: 5, burst: 20 }),
            block: parse_cidr_list("198.51.100.0/24").unwrap(),
            hsts: None,
            redirect: None,
        };
        let c = RouteConfig::generate(2, std::slice::from_ref(&e)).unwrap();
        let back = RouteConfig::parse(&c.render()).unwrap();
        assert_eq!(back, c);
        // Changing only the rules is a change: the proxy must get a new version.
        let open = RouteConfig::generate(2, &[entry("a.example.com", "web-1", 80)]).unwrap();
        assert!(!c.same_routes(&open));
        // A hash that is not Argon2 or a bad user name is refused.
        for (user, hash) in [
            ("ops", "plain"),
            ("o:ps", "$argon2id$x"),
            ("", "$argon2id$x"),
        ] {
            e.access.auth = Some(BasicAuth {
                user: user.into(),
                hash: hash.into(),
            });
            assert!(
                RouteConfig::generate(1, std::slice::from_ref(&e)).is_err(),
                "{user}"
            );
        }
        assert!(
            RouteConfig::parse(
                r#"{"version":1,"routes":[{"host":"a.example.com","upstream":"w:1","allow":["nope"]}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn the_rate_limit_form_is_parsed_strictly() {
        assert_eq!(parse_rate_limit("", "50"), Ok(None));
        assert_eq!(
            parse_rate_limit(" 5 ", ""),
            Ok(Some(RateLimit { rps: 5, burst: 5 }))
        );
        assert_eq!(
            parse_rate_limit("5", "20"),
            Ok(Some(RateLimit { rps: 5, burst: 20 }))
        );
        for bad in ["0", "-1", "+3", "1.5", "x", "10001"] {
            assert_eq!(
                parse_rate_limit(bad, ""),
                Err("ratelimit.invalid.rps"),
                "{bad}"
            );
        }
        for bad in ["0", "100001", "y"] {
            assert_eq!(
                parse_rate_limit("5", bad),
                Err("ratelimit.invalid.burst"),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_bad_rate_or_a_long_block_list_is_refused_in_the_file() {
        let base = r#"{"version":1,"routes":[{"host":"a.example.com","upstream":"w:1","#;
        for rate in [r#"{"rps":0,"burst":1}"#, r#"{"rps":1,"burst":0}"#] {
            let text = format!(r#"{base}"rate":{rate}}}]}}"#);
            assert!(RouteConfig::parse(&text).is_err(), "{rate}");
        }
        assert!(
            RouteConfig::parse(&format!(
                r#"{base}"rate":{{"rps":1,"burst":1}},"block":["1.2.3.4"]}}]}}"#
            ))
            .is_ok()
        );
        let many: Vec<String> = (0..=MAX_ALLOW_ENTRIES)
            .map(|i| format!("\"10.0.{i}.0/24\""))
            .collect();
        let text = format!(r#"{base}"block":[{}]}}]}}"#, many.join(","));
        assert!(RouteConfig::parse(&text).is_err());
    }

    #[test]
    fn a_file_the_proxy_would_refuse_is_never_generated() {
        // 250 routes with 100 IPv6 host entries each pass every count check.
        let block = (0..MAX_ALLOW_ENTRIES)
            .map(|i| format!("abcd:abcd:abcd:abcd:abcd:abcd:abcd:{i:04x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let entries: Vec<RouteEntry> = (0..250)
            .map(|i| {
                let mut e = entry(&format!("a{i}.example.com"), "web", 80);
                e.access.block = parse_cidr_list(&block).unwrap();
                e
            })
            .collect();
        assert_eq!(
            RouteConfig::generate(1, &entries),
            Err(ConfigError::TooLarge)
        );
        assert!(RouteConfig::generate(1, &entries[..50]).is_ok());
    }

    #[test]
    fn the_maintenance_message_is_bounded() {
        assert_eq!(parse_maintenance_message("  hi  ").as_deref(), Ok("hi"));
        assert_eq!(parse_maintenance_message(""), Ok(String::new()));
        assert!(parse_maintenance_message(&"x".repeat(MAX_MESSAGE_CHARS + 1)).is_err());
        assert!(parse_maintenance_message("a\0b").is_err());
        assert!(valid_auth_user("ops.team@x-1") && !valid_auth_user("a:b") && !valid_auth_user(""));
    }

    #[test]
    fn hsts_and_redirect_round_trip_and_unset_ones_leave_no_bytes() {
        let plain = RouteConfig::generate(1, &[entry("a.example.com", "web-1", 80)])
            .unwrap()
            .render();
        assert_eq!(
            plain,
            r#"{"version":1,"routes":[{"host":"a.example.com","upstream":"web-1:80"}]}"#
        );
        let mut main = entry("example.com", "web-1", 80);
        main.access.hsts = Some(86_400);
        let mut www = entry("www.example.com", "web-1", 80);
        www.access.redirect = Some("example.com".into());
        let c = RouteConfig::generate(1, &[main, www]).unwrap();
        let text = c.render();
        assert!(text.contains(r#""hsts":86400"#) && text.contains(r#""redirect":"example.com""#));
        assert_eq!(RouteConfig::parse(&text).unwrap(), c);
    }

    #[test]
    fn a_redirect_to_nowhere_itself_or_a_chain_is_refused() {
        let with = |host: &str, to: Option<&str>| {
            let mut e = entry(host, "web-1", 80);
            e.access.redirect = to.map(str::to_owned);
            e
        };
        let a = with("a.example.com", Some("b.example.com"));
        let b = with("b.example.com", None);
        assert!(RouteConfig::generate(1, &[a.clone(), b.clone()]).is_ok());
        // Missing target.
        assert!(RouteConfig::generate(1, std::slice::from_ref(&a)).is_err());
        // To itself.
        assert!(RouteConfig::generate(1, &[with("a.example.com", Some("a.example.com"))]).is_err());
        // A loop and a chain.
        let loop_b = with("b.example.com", Some("a.example.com"));
        assert!(RouteConfig::generate(1, &[a.clone(), loop_b]).is_err());
        let c = with("c.example.com", Some("a.example.com"));
        assert!(RouteConfig::generate(1, &[a, b, c]).is_err());
    }

    #[test]
    fn the_hsts_form_accepts_only_the_offered_ages() {
        assert_eq!(parse_hsts(""), Ok(None));
        assert_eq!(parse_hsts(" 86400 "), Ok(Some(86_400)));
        for bad in ["0", "1", "-5", "+300", "31536001", "x", "86400s"] {
            assert_eq!(parse_hsts(bad), Err("hsts.invalid.max_age"), "{bad}");
        }
        let mut e = entry("a.example.com", "web-1", 80);
        e.access.hsts = Some(0);
        assert!(RouteConfig::generate(1, std::slice::from_ref(&e)).is_err());
        e.access.hsts = Some(MAX_HSTS_AGE + 1);
        assert!(RouteConfig::generate(1, &[e]).is_err());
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

#[cfg(test)]
mod cidr_props {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::*;

    fn a4(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(n))
    }

    fn a6(n: u128) -> IpAddr {
        IpAddr::V6(Ipv6Addr::from(n))
    }

    fn mask4(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(prefix))
        }
    }

    fn mask6(prefix: u8) -> u128 {
        if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - u32::from(prefix))
        }
    }

    fn block4(ip: u32, prefix: u8) -> Cidr {
        Cidr::parse(&format!("{}/{prefix}", Ipv4Addr::from(ip))).unwrap()
    }

    fn block6(ip: u128, prefix: u8) -> Cidr {
        Cidr::parse(&format!("{}/{prefix}", Ipv6Addr::from(ip))).unwrap()
    }

    /// `contains` reads an address of the `::ffff:a.b.c.d` form as the IPv4 address, so a
    /// block or probe in that range is a different case from the plain IPv6 ones below.
    fn is_plain_v6(n: u128) -> bool {
        a6(n).to_canonical().is_ipv6()
    }

    fn any_cidr() -> impl Strategy<Value = Cidr> {
        prop_oneof![
            (any::<u32>(), 0u8..=32).prop_map(|(ip, p)| block4(ip, p)),
            (any::<u128>(), 0u8..=128).prop_map(|(ip, p)| block6(ip, p)),
        ]
    }

    proptest! {
        #[test]
        fn v4_block_holds_its_ends_and_not_the_neighbours(ip in any::<u32>(), prefix in 0u8..=32) {
            let net = ip & mask4(prefix);
            let last = net | !mask4(prefix);
            let block = block4(ip, prefix);
            prop_assert!(block.contains(a4(ip)));
            prop_assert!(block.contains(a4(net)));
            prop_assert!(block.contains(a4(last)));
            if net > 0 {
                prop_assert!(!block.contains(a4(net - 1)));
            }
            if last < u32::MAX {
                prop_assert!(!block.contains(a4(last + 1)));
            }
            prop_assert_eq!(String::from(block), format!("{}/{prefix}", Ipv4Addr::from(net)));
        }

        #[test]
        fn v6_block_holds_its_ends_and_not_the_neighbours(ip in any::<u128>(), prefix in 0u8..=128) {
            let net = ip & mask6(prefix);
            let last = net | !mask6(prefix);
            prop_assume!(is_plain_v6(ip) && is_plain_v6(net) && is_plain_v6(last));
            let block = block6(ip, prefix);
            prop_assert!(block.contains(a6(ip)));
            prop_assert!(block.contains(a6(net)));
            prop_assert!(block.contains(a6(last)));
            if net > 0 {
                prop_assert!(!block.contains(a6(net - 1)));
            }
            if last < u128::MAX {
                prop_assert!(!block.contains(a6(last + 1)));
            }
            prop_assert_eq!(String::from(block), format!("{}/{prefix}", Ipv6Addr::from(net)));
        }

        #[test]
        fn a_block_never_matches_the_other_family(
            ip4 in any::<u32>(),
            ip6 in any::<u128>(),
            p4 in 0u8..=32,
            p6 in 0u8..=128,
        ) {
            prop_assume!(is_plain_v6(ip6));
            prop_assert!(!block4(ip4, p4).contains(a6(ip6)));
            prop_assert!(!block6(ip6, p6).contains(a4(ip4)));
        }

        #[test]
        fn mask_never_panics_and_keeps_the_family(
            ip4 in any::<u32>(),
            ip6 in any::<u128>(),
            p4 in 0u8..=32,
            p6 in 0u8..=128,
        ) {
            prop_assert_eq!(mask(a4(ip4), p4), a4(ip4 & mask4(p4)));
            prop_assert_eq!(mask(a6(ip6), p6), a6(ip6 & mask6(p6)));
        }

        #[test]
        fn a_list_survives_text_and_back(list in prop::collection::vec(any_cidr(), 0..8)) {
            prop_assert_eq!(parse_cidr_list(&cidr_list_text(&list)), Ok(list));
        }
    }

    #[test]
    fn mask_handles_the_shortest_and_longest_prefix() {
        let (v4, v6) = (0xc0a8_0102_u32, (0x2001_0db8_u128 << 96) | 1);
        assert_eq!(mask(a4(v4), 0), a4(0));
        assert_eq!(mask(a4(v4), 32), a4(v4));
        assert_eq!(mask(a6(v6), 0), a6(0));
        assert_eq!(mask(a6(v6), 128), a6(v6));
    }
}
