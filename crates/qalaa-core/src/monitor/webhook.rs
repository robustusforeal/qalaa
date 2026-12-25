//! The alert webhook: which URLs are allowed, and how a delivery is signed.
//!
//! The URL is typed by the Owner but the panel is the one that connects, so it must not
//! become a way to reach the panel's own network. `check` is run before every delivery
//! (firing and resolved alike), never only when the URL is saved, because DNS can change.
//! The caller then connects to the addresses `check` returned, not to a second lookup.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::hook::signature_header;

/// Why a URL was refused. The text never repeats the URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    #[error("only https addresses are allowed")]
    Scheme,
    #[error("the address is not valid")]
    Syntax,
    #[error("the host name is not allowed")]
    Host,
    #[error("the host resolves to a private or reserved address")]
    Private,
    #[error("the host name did not resolve")]
    Resolve,
}

impl UrlError {
    /// Translation key of the message.
    pub fn key(self) -> &'static str {
        match self {
            UrlError::Scheme => "webhook.invalid.scheme",
            UrlError::Syntax => "webhook.invalid.syntax",
            UrlError::Host => "webhook.invalid.host",
            UrlError::Private => "webhook.invalid.private",
            UrlError::Resolve => "webhook.invalid.resolve",
        }
    }
}

fn v4_public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0                                   // "this network"
        || a == 10                             // RFC 1918
        || (a == 100 && (64..=127).contains(&b)) // shared address space (CGNAT)
        || a == 127                            // loopback
        || (a == 169 && b == 254)              // link-local, cloud metadata
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)      // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2)      // documentation
        || (a == 192 && b == 88 && c == 99)    // 6to4 relay
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))  // benchmarking
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224) // multicast, reserved, broadcast
}

fn v6_public(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Only global unicast 2000::/3 can be a public destination. That alone rules out
    // loopback, unspecified, link-local, ULA, multicast, IPv4-compatible and NAT64 forms.
    let global = (s[0] & 0xe000) == 0x2000;
    let special = (s[0] == 0x2001 && s[1] < 0x0200) // 2001::/23 protocol assignments, Teredo
        || (s[0] == 0x2001 && s[1] == 0x0db8)       // documentation
        || s[0] == 0x2002                           // 6to4 embeds an IPv4 address
        || (s[0] == 0x3fff && s[1] < 0x1000); // documentation
    global && !special
}

/// True only for an address on the public internet. IPv4 inside IPv6 (`::ffff:a.b.c.d`)
/// is judged as the IPv4 address.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4_public(v4),
        IpAddr::V6(v6) => v6_public(v6),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookUrl {
    pub host: String,
    pub port: u16,
    /// Set when the host is an IP address, not a name.
    pub literal: Option<IpAddr>,
}

const BAD_SUFFIXES: &[&str] = &[".localhost", ".local", ".internal", ".localdomain", ".lan"];

fn host_name_ok(h: &str) -> bool {
    h.len() <= 253
        && h.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        // A final label that starts with a digit is read as part of an IPv4 address by
        // some parsers (`127.1`, `0x7f.1`). Real top-level domains start with a letter.
        && h.rsplit('.').next().is_some_and(|l| l.starts_with(|c: char| c.is_ascii_alphabetic()))
}

/// The syntax check, without any network access.
pub fn parse_url(s: &str) -> Result<WebhookUrl, UrlError> {
    let s = s.trim();
    if s.len() > 500 {
        return Err(UrlError::Syntax);
    }
    let rest = s.strip_prefix("https://").ok_or(UrlError::Scheme)?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    // One strict alphabet for the rest, so every URL parser reads it the same way.
    if !tail
        .bytes()
        .all(|b| b.is_ascii_graphic() && b != b'\\' && b != b'#')
    {
        return Err(UrlError::Syntax);
    }
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (h, after) = inner.split_once(']').ok_or(UrlError::Syntax)?;
        match after {
            "" => (h, None),
            _ => (h, Some(after.strip_prefix(':').ok_or(UrlError::Syntax)?)),
        }
    } else if authority.matches(':').count() > 1 {
        return Err(UrlError::Syntax);
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    let port = match port {
        None => 443,
        // The number must read back exactly as typed: no `+443`, no `0443`, no zero.
        Some(text) => match text.parse::<u16>() {
            Ok(n) if n != 0 && n.to_string() == text => n,
            _ => return Err(UrlError::Syntax),
        },
    };
    if host.is_empty() {
        return Err(UrlError::Syntax);
    }
    let host = host.to_ascii_lowercase();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(WebhookUrl {
            host,
            port,
            literal: Some(ip),
        });
    }
    if authority.starts_with('[') || !host_name_ok(&host) {
        return Err(UrlError::Syntax);
    }
    if host == "localhost" || BAD_SUFFIXES.iter().any(|x| host.ends_with(x)) {
        return Err(UrlError::Host);
    }
    Ok(WebhookUrl {
        host,
        port,
        literal: None,
    })
}

pub trait Resolve: Send + Sync {
    fn resolve(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = std::io::Result<Vec<IpAddr>>> + Send;
}

/// Syntax, then a lookup, then the address check. Every address the name resolves to
/// must be public: one private answer refuses the whole host. Returns the addresses to
/// connect to.
pub async fn check<R: Resolve>(
    url: &str,
    resolver: &R,
) -> Result<(WebhookUrl, Vec<SocketAddr>), UrlError> {
    let parsed = parse_url(url)?;
    let ips = match parsed.literal {
        Some(ip) => vec![ip],
        None => resolver
            .resolve(&parsed.host, parsed.port)
            .await
            .map_err(|_| UrlError::Resolve)?,
    };
    if ips.is_empty() {
        return Err(UrlError::Resolve);
    }
    if !ips.iter().all(|ip| is_public_ip(*ip)) {
        return Err(UrlError::Private);
    }
    let port = parsed.port;
    Ok((
        parsed,
        ips.into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect(),
    ))
}

// ---- signing ---------------------------------------------------------------

/// What the receiver gets. `at` is unix seconds.
#[derive(Debug, Clone)]
pub struct AlertEvent<'a> {
    /// `firing`, `resolved` or `test`.
    pub event: &'a str,
    pub id: i64,
    pub metric: &'a str,
    pub severity: &'a str,
    pub target: &'a str,
    pub label: &'a str,
    pub value: Option<f64>,
    pub threshold: f64,
    pub at: i64,
    /// Why it failed, already redacted. Empty when the numbers say it all.
    pub detail: &'a str,
}

pub fn body(e: &AlertEvent<'_>) -> String {
    serde_json::json!({
        "event": e.event,
        "id": e.id,
        "metric": e.metric,
        "severity": e.severity,
        "target": e.target,
        "label": e.label,
        "value": e.value,
        "threshold": e.threshold,
        "at": e.at,
        "detail": e.detail,
    })
    .to_string()
}

/// `sha256=<hex>`: HMAC-SHA256, keyed with the stored secret, over `<timestamp>.<body>`.
/// The timestamp travels in `X-Qalaa-Timestamp`, so a receiver can refuse old deliveries.
pub fn sign(secret: &[u8], timestamp: i64, body: &str) -> String {
    signature_header(secret, format!("{timestamp}.{body}").as_bytes())
}

/// What a receiver does: recompute and compare in constant time.
pub fn verify(secret: &[u8], timestamp: i64, body: &str, header: Option<&str>) -> bool {
    crate::hook::signature_ok(secret, format!("{timestamp}.{body}").as_bytes(), header)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(Vec<IpAddr>);

    impl Resolve for Fake {
        async fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<IpAddr>> {
            Ok(self.0.clone())
        }
    }

    struct Broken;

    impl Resolve for Broken {
        async fn resolve(&self, _: &str, _: u16) -> std::io::Result<Vec<IpAddr>> {
            Err(std::io::Error::other("no such host"))
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    async fn verdict(url: &str, answers: &[&str]) -> Result<Vec<SocketAddr>, UrlError> {
        let r = Fake(answers.iter().map(|a| ip(a)).collect());
        check(url, &r).await.map(|(_, a)| a)
    }

    #[test]
    fn private_and_reserved_addresses_are_not_public() {
        for s in [
            "127.0.0.1",
            "127.8.8.8",
            "10.0.0.5",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.1",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.0.1",
            "192.0.2.5",
            "198.18.0.1",
            "198.51.100.7",
            "203.0.113.9",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
            "::ffff:169.254.169.254",
            "::10.0.0.1",
            "64:ff9b::7f00:1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "2001::1",
            "fec0::1",
        ] {
            assert!(!is_public_ip(ip(s)), "{s} must be refused");
        }
    }

    #[test]
    fn public_addresses_are_allowed() {
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "172.15.0.1",
            "172.32.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "198.17.0.1",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "2a00:1450:4009::200e",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_ip(ip(s)), "{s} must be allowed");
        }
    }

    /// For each range: the address just below (public), its first and last address
    /// (refused) and the address just above (public).
    #[test]
    fn every_ipv4_range_edge_is_judged_exactly() {
        let ranges: [(&str, &str, &str, &str); 14] = [
            // (below, first, last, above)
            ("", "0.0.0.0", "0.255.255.255", "1.0.0.0"),
            ("9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0"),
            (
                "100.63.255.255",
                "100.64.0.0",
                "100.127.255.255",
                "100.128.0.0",
            ),
            (
                "126.255.255.255",
                "127.0.0.0",
                "127.255.255.255",
                "128.0.0.0",
            ),
            (
                "169.253.255.255",
                "169.254.0.0",
                "169.254.255.255",
                "169.255.0.0",
            ),
            (
                "172.15.255.255",
                "172.16.0.0",
                "172.31.255.255",
                "172.32.0.0",
            ),
            ("191.255.255.255", "192.0.0.0", "192.0.0.255", "192.0.1.0"),
            ("192.0.1.255", "192.0.2.0", "192.0.2.255", "192.0.3.0"),
            (
                "192.88.98.255",
                "192.88.99.0",
                "192.88.99.255",
                "192.88.100.0",
            ),
            (
                "192.167.255.255",
                "192.168.0.0",
                "192.168.255.255",
                "192.169.0.0",
            ),
            (
                "198.17.255.255",
                "198.18.0.0",
                "198.19.255.255",
                "198.20.0.0",
            ),
            (
                "198.51.99.255",
                "198.51.100.0",
                "198.51.100.255",
                "198.51.101.0",
            ),
            (
                "203.0.112.255",
                "203.0.113.0",
                "203.0.113.255",
                "203.0.114.0",
            ),
            // Everything from 224.0.0.0 up is refused; the top has no "above".
            ("223.255.255.255", "224.0.0.0", "255.255.255.255", ""),
        ];
        for (below, first, last, above) in ranges {
            if !below.is_empty() {
                assert!(
                    is_public_ip(ip(below)),
                    "{below} (just below) must be allowed"
                );
            }
            assert!(!is_public_ip(ip(first)), "{first} (start) must be refused");
            assert!(!is_public_ip(ip(last)), "{last} (end) must be refused");
            if !above.is_empty() {
                assert!(
                    is_public_ip(ip(above)),
                    "{above} (just above) must be allowed"
                );
            }
        }
    }

    #[test]
    fn every_ipv6_prefix_edge_is_judged_exactly() {
        for s in [
            "2000::",                                 // first global unicast address
            "2001:200::",                             // first address after 2001::/23
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", // just below documentation
            "2001:db9::",                             // just above documentation
            "2001:ffff::",
            "2003::",                                  // just above 6to4
            "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", // just below 3fff::/20
            "3fff:1000::",                             // first address after 3fff::/20
            "3fff:ffff::",
        ] {
            assert!(is_public_ip(ip(s)), "{s} must be allowed");
        }
        for s in [
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", // last address before 2000::/3
            "2001::",                                  // first address of 2001::/23
            "2001:1ff::",
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", // last address of 2001::/23
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "2002::",
            "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "3fff::",
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", // last address of 3fff::/20
            "4000::",                                 // first address past 2000::/3
        ] {
            assert!(!is_public_ip(ip(s)), "{s} must be refused");
        }
    }
    #[test]
    fn only_https_and_plain_urls_parse() {
        let u = parse_url("https://hooks.example.com/in/abc?x=1").unwrap();
        assert_eq!(
            (u.host.as_str(), u.port, u.literal),
            ("hooks.example.com", 443, None)
        );
        assert_eq!(
            parse_url("https://Hooks.Example.com:8443/").unwrap().port,
            8443
        );
        assert_eq!(
            parse_url("https://8.8.8.8/x").unwrap().literal,
            Some(ip("8.8.8.8"))
        );
        assert_eq!(
            parse_url("https://[2606:4700::1111]:444/x").unwrap().port,
            444
        );
        for (bad, why) in [
            ("http://hooks.example.com/", UrlError::Scheme),
            ("ftp://hooks.example.com/", UrlError::Scheme),
            ("//hooks.example.com/", UrlError::Scheme),
            ("hooks.example.com", UrlError::Scheme),
            ("https://user:pw@hooks.example.com/", UrlError::Syntax),
            ("https://hooks.example.com@evil.example/", UrlError::Syntax),
            (
                "https://hooks.example.com\\@evil.example/",
                UrlError::Syntax,
            ),
            ("https://hooks.example.com:0/", UrlError::Syntax),
            ("https://hooks.example.com:99999/", UrlError::Syntax),
            ("https://hooks.example.com:+443/", UrlError::Syntax),
            ("https://hooks.example.com:0443/", UrlError::Syntax),
            ("https://hooks.example.com/a#frag", UrlError::Syntax),
            ("https://hooks.example.com/a b", UrlError::Syntax),
            ("https://hooks.example.com/a\r\nHost: x", UrlError::Syntax),
            ("https://", UrlError::Syntax),
            ("https://.example.com/", UrlError::Syntax),
            ("https://exa_mple.com/", UrlError::Syntax),
            ("https://127.1/", UrlError::Syntax),
            ("https://0x7f.1/", UrlError::Syntax),
            ("https://2130706433/", UrlError::Syntax),
            ("https://localhost/", UrlError::Host),
            ("https://LOCALHOST:8443/", UrlError::Host),
            ("https://app.localhost/", UrlError::Host),
            ("https://printer.local/", UrlError::Host),
            ("https://db.internal/", UrlError::Host),
        ] {
            assert_eq!(parse_url(bad), Err(why), "{bad}");
        }
    }

    #[tokio::test]
    async fn address_literals_are_judged_without_a_lookup() {
        for bad in [
            "https://127.0.0.1/",
            "https://10.1.2.3/hook",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[fd00::1]/",
        ] {
            assert_eq!(
                check(bad, &Broken).await.err(),
                Some(UrlError::Private),
                "{bad}"
            );
        }
        assert_eq!(
            verdict("https://8.8.8.8/x", &[]).await.unwrap(),
            vec![SocketAddr::new(ip("8.8.8.8"), 443)]
        );
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_a_private_address_is_refused() {
        // DNS rebinding and plain misconfiguration look the same: the answer decides.
        for answer in [
            &["10.0.0.5"][..],
            &["127.0.0.1"],
            &["169.254.169.254"],
            &["::1"],
            &["fd00::5"],
        ] {
            assert_eq!(
                verdict("https://hooks.example.com/x", answer).await.err(),
                Some(UrlError::Private),
                "{answer:?}"
            );
        }
        // One private answer among public ones refuses the host too.
        assert_eq!(
            verdict("https://hooks.example.com/x", &["8.8.8.8", "10.0.0.5"])
                .await
                .err(),
            Some(UrlError::Private)
        );
    }

    #[tokio::test]
    async fn a_public_answer_is_returned_for_connecting() {
        let got = verdict(
            "https://hooks.example.com:8443/x",
            &["93.184.216.34", "2606:4700::1111"],
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            vec![
                SocketAddr::new(ip("93.184.216.34"), 8443),
                SocketAddr::new(ip("2606:4700::1111"), 8443)
            ]
        );
    }

    #[tokio::test]
    async fn a_failed_or_empty_lookup_is_refused() {
        assert_eq!(
            check("https://hooks.example.com/x", &Broken).await.err(),
            Some(UrlError::Resolve)
        );
        assert_eq!(
            verdict("https://hooks.example.com/x", &[]).await.err(),
            Some(UrlError::Resolve)
        );
    }

    #[test]
    fn every_refusal_is_translated() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for e in [
            UrlError::Scheme,
            UrlError::Syntax,
            UrlError::Host,
            UrlError::Private,
            UrlError::Resolve,
        ] {
            assert!(
                ar.contains_key(e.key()) && en.contains_key(e.key()),
                "{e:?}"
            );
            assert!(
                !e.to_string().contains("://"),
                "the text never repeats an address"
            );
        }
    }

    fn random_secret() -> Vec<u8> {
        crate::auth::token::random_bytes::<32>().unwrap().to_vec()
    }

    #[test]
    fn a_signature_matches_only_its_secret_time_and_body() {
        let secret = random_secret();
        let body = r#"{"event":"firing"}"#;
        let sig = sign(&secret, 1_800_000_000, body);
        assert!(sig.starts_with("sha256=") && sig.len() == 7 + 64);
        assert!(verify(&secret, 1_800_000_000, body, Some(&sig)));
        assert!(
            !verify(&secret, 1_800_000_001, body, Some(&sig)),
            "another time"
        );
        assert!(!verify(
            &secret,
            1_800_000_000,
            r#"{"event":"resolved"}"#,
            Some(&sig)
        ));
        assert!(
            !verify(&random_secret(), 1_800_000_000, body, Some(&sig)),
            "another key"
        );
        assert!(!verify(&secret, 1_800_000_000, body, None));
        assert!(!verify(&secret, 1_800_000_000, body, Some("sha256=00")));
        assert_eq!(sig, sign(&secret, 1_800_000_000, body), "stable");
    }

    #[test]
    fn the_body_is_json_with_the_fields_a_receiver_needs() {
        let e = AlertEvent {
            detail: "",
            event: "firing",
            id: 7,
            metric: "disk_pct",
            severity: "warning",
            target: "server:1/disk:/",
            label: "srv / disk /",
            value: Some(91.5),
            threshold: 85.0,
            at: 1_800_000_000,
        };
        let v: serde_json::Value = serde_json::from_str(&body(&e)).unwrap();
        assert_eq!(v["event"], "firing");
        assert_eq!(v["id"], 7);
        assert_eq!(v["metric"], "disk_pct");
        assert_eq!(v["value"], 91.5);
        assert_eq!(v["at"], 1_800_000_000);
        let none = AlertEvent { value: None, ..e };
        let v: serde_json::Value = serde_json::from_str(&body(&none)).unwrap();
        assert!(v["value"].is_null());
    }
}
