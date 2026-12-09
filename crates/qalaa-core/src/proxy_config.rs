//! The route file shared by the panel (which generates and writes it) and the proxy
//! (which reads, validates and hot-reloads it). Everything here is pure: no I/O.
//!
//! File format, canonical form: `{"version":N,"routes":[{"host":"a.example.com",
//! "upstream":"qalaa-web-1a2b:8080"}]}`. Routes are a list so a duplicate host is a
//! detectable error and not a silent overwrite.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Paths on the managed server, relative to the SSH user's home directory.
pub const CONFIG_PATH: &str = ".qalaa/proxy/routes.json";
pub const STATUS_PATH: &str = ".qalaa/proxy/status.json";

pub const MAX_ROUTES: usize = 1000;
pub const MAX_FILE_BYTES: usize = 1 << 20;

/// i18n keys the validators in this module can return.
pub const ERROR_KEYS: &[&str] = &["domains.invalid.host"];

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
        for r in &self.routes {
            if !seen.insert(r.host.as_str()) {
                return Err(ConfigError::Duplicate(r.host.as_str().to_owned()));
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
            routes.push(Route { host, upstream });
        }
        routes.sort_by(|a, b| a.host.cmp(&b.host));
        let c = Self { version, routes };
        c.validate()?;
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
    /// Seconds since the Unix epoch.
    pub issued_at: Option<u64>,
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
                error: Some("rate limited".into()),
            }],
        };
        let text = serde_json::to_string(&s).unwrap();
        assert_eq!(ProxyStatus::parse(&text), Some(s));
        assert_eq!(ProxyStatus::parse("{"), None);
        assert_eq!(
            ProxyStatus::parse(
                r#"{"config_version":1,"certs":[{"host":"a.b","state":"weird","issued_at":null,"error":null}]}"#
            ),
            None
        );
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
