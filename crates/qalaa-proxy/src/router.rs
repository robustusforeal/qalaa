//! What the proxy does with one request, as a pure function. The Pingora layer only turns
//! the answer into bytes on the wire, so the rules are testable on any platform.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use qalaa_core::proxy_access;
use qalaa_core::proxy_config::{BasicAuth, Route, Upstream, sha256_hex};

use crate::acme::Challenges;
use crate::routes::Active;

pub const HEALTH_PATH: &str = "/healthz";
pub const ACME_PREFIX: &str = "/.well-known/acme-challenge/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// Port 80: redirects to HTTPS and answers ACME challenges.
    Http,
    /// Port 443: forwards to the upstream of the requested host.
    Https,
}

/// What the request says about who sent it. `ip` is the address of the TCP peer: the
/// proxy is the first hop and never believes `X-Forwarded-For`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Client<'a> {
    pub ip: Option<IpAddr>,
    pub authorization: Option<&'a str>,
}

/// How long a good basic auth check is remembered, so a page with many assets does not
/// run Argon2 once per request.
const AUTH_CACHE_TTL: Duration = Duration::from_secs(60);
const AUTH_CACHE_MAX: usize = 1024;

/// Remembers successful basic auth checks, keyed by the stored hash and the exact header.
/// Changing the password changes the hash, so the old entries stop matching at once.
#[derive(Default)]
pub struct AuthCache {
    ok: Mutex<HashMap<String, Instant>>,
}

impl AuthCache {
    pub fn check(&self, auth: &BasicAuth, header: Option<&str>) -> bool {
        let Some(h) = header else { return false };
        let key = sha256_hex(&format!("{}\0{h}", auth.hash));
        let now = Instant::now();
        {
            let map = self
                .ok
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.get(&key).is_some_and(|t| *t > now) {
                return true;
            }
        }
        if !proxy_access::check(auth, header) {
            return false;
        }
        let mut map = self
            .ok
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= AUTH_CACHE_MAX {
            map.retain(|_, t| *t > now);
            if map.len() >= AUTH_CACHE_MAX {
                map.clear();
            }
        }
        map.insert(key, now + AUTH_CACHE_TTL);
        true
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// 200 with this JSON body.
    Health(String),
    /// 200 with this key authorization as plain text.
    Challenge(String),
    NotFound,
    /// 301 to this absolute URL.
    Redirect(String),
    Forward(Upstream),
    /// 403: the client address is not in the domain's allowlist.
    Forbidden,
    /// 401 with a `WWW-Authenticate: Basic` challenge.
    Unauthorized,
    /// 503 with `Retry-After` and this HTML page.
    Maintenance(String),
    /// The credentials are present and must be checked (slow, Argon2) before forwarding.
    /// Finish it with `finish_auth`, off the async worker.
    Authenticate {
        upstream: Upstream,
        auth: BasicAuth,
        header: String,
    },
}

/// Seconds a client is told to wait during maintenance.
pub const RETRY_AFTER_SECS: u32 = 120;
pub const AUTH_CHALLENGE: &str = r#"Basic realm="Qalaa", charset="UTF-8""#;

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

/// The page shown during maintenance. The custom message is plain text and is escaped.
pub fn maintenance_page(message: &str) -> String {
    let custom = if message.trim().is_empty() {
        String::new()
    } else {
        format!(
            r#"<p style="white-space:pre-wrap">{}</p>"#,
            esc(message.trim())
        )
    };
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>Maintenance</title></head>\
         <body style=\"font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;text-align:center\">\
         <h1>Under maintenance</h1><p>We will be back shortly. Please try again later.</p>\
         <p dir=\"rtl\" lang=\"ar\">الموقع تحت الصيانة حاليًا. يرجى المحاولة لاحقًا.</p>{custom}</body></html>"
    )
}

/// Runs the access rules of a route in order: address allowlist, maintenance, then
/// credentials. The cheap checks come first so a denied client never costs a hash.
fn gate(route: &Route, client: &Client<'_>) -> Decision {
    let in_list = |list: &[qalaa_core::proxy_config::Cidr]| {
        client
            .ip
            .is_some_and(|ip| list.iter().any(|c| c.contains(ip)))
    };
    if !route.allow.is_empty() && !in_list(&route.allow) {
        return Decision::Forbidden;
    }
    if let Some(m) = &route.maintenance
        && !in_list(&m.allow)
    {
        return Decision::Maintenance(maintenance_page(&m.message));
    }
    match (&route.auth, client.authorization) {
        (None, _) => Decision::Forward(route.upstream.clone()),
        (Some(_), None) => Decision::Unauthorized,
        (Some(a), Some(h)) => Decision::Authenticate {
            upstream: route.upstream.clone(),
            auth: a.clone(),
            header: h.to_owned(),
        },
    }
}

/// Turns `Authenticate` into `Forward` or `Unauthorized`. Anything else passes through.
pub fn finish_auth(d: Decision, cache: &AuthCache) -> Decision {
    match d {
        Decision::Authenticate {
            upstream,
            auth,
            header,
        } => {
            if cache.check(&auth, Some(&header)) {
                Decision::Forward(upstream)
            } else {
                Decision::Unauthorized
            }
        }
        other => other,
    }
}

/// `host` is already normalized. `path_and_query` starts with `/`.
pub fn decide(
    listener: Listener,
    path_and_query: &str,
    host: &str,
    active: &Active,
    challenges: &Challenges,
    https_port: u16,
    client: &Client<'_>,
) -> Decision {
    let path = path_and_query.split('?').next().unwrap_or("");
    if path == HEALTH_PATH {
        return Decision::Health(format!(
            r#"{{"status":"ok","config_version":{}}}"#,
            active.version()
        ));
    }
    let route = active.route(host);
    match listener {
        Listener::Http => {
            if let Some(token) = path.strip_prefix(ACME_PREFIX) {
                return challenges
                    .get(token)
                    .map_or(Decision::NotFound, Decision::Challenge);
            }
            match route {
                // `host` is a configured hostname here, so it is safe to put in a header.
                Some(_) if https_port == 443 => {
                    Decision::Redirect(format!("https://{host}{path_and_query}"))
                }
                Some(_) => {
                    Decision::Redirect(format!("https://{host}:{https_port}{path_and_query}"))
                }
                None => Decision::NotFound,
            }
        }
        Listener::Https => route.map_or(Decision::NotFound, |r| gate(r, client)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::RouteStore;

    fn active() -> std::sync::Arc<Active> {
        let s = RouteStore::new();
        s.load_text(r#"{"version":7,"routes":[{"host":"a.example.com","upstream":"web-1:8080"}]}"#);
        s.current()
    }

    fn go(l: Listener, pq: &str, host: &str, c: &Challenges, port: u16) -> Decision {
        decide(l, pq, host, &active(), c, port, &Client::default())
    }

    #[test]
    fn health_answers_on_both_listeners_for_any_host_with_the_version() {
        let c = Challenges::default();
        for l in [Listener::Http, Listener::Https] {
            for host in ["a.example.com", "unknown.example.com", ""] {
                assert_eq!(
                    go(l, "/healthz", host, &c, 443),
                    Decision::Health(r#"{"status":"ok","config_version":7}"#.into())
                );
            }
            assert!(matches!(
                go(l, "/healthz?x=1", "a.example.com", &c, 443),
                Decision::Health(_)
            ));
            assert_eq!(
                go(l, "/healthz/", "unknown.example.com", &c, 443),
                Decision::NotFound
            );
        }
    }

    #[test]
    fn http_redirects_known_hosts_to_https_and_keeps_path_and_query() {
        let c = Challenges::default();
        assert_eq!(
            go(Listener::Http, "/a/b?x=1", "a.example.com", &c, 443),
            Decision::Redirect("https://a.example.com/a/b?x=1".into())
        );
        assert_eq!(
            go(Listener::Http, "/", "a.example.com", &c, 8443),
            Decision::Redirect("https://a.example.com:8443/".into())
        );
        assert_eq!(
            go(Listener::Http, "/", "evil.example.com", &c, 443),
            Decision::NotFound
        );
        assert_eq!(go(Listener::Http, "/", "", &c, 443), Decision::NotFound);
    }

    #[test]
    fn acme_challenges_are_answered_on_http_only_and_only_when_known() {
        let c = Challenges::default();
        c.set("tok123", "tok123.thumb");
        assert_eq!(
            go(
                Listener::Http,
                "/.well-known/acme-challenge/tok123",
                "unknown.example.com",
                &c,
                443
            ),
            Decision::Challenge("tok123.thumb".into())
        );
        assert_eq!(
            go(
                Listener::Http,
                "/.well-known/acme-challenge/other",
                "a.example.com",
                &c,
                443
            ),
            Decision::NotFound
        );
        // Over HTTPS the same path is an ordinary request to the app.
        assert!(matches!(
            go(
                Listener::Https,
                "/.well-known/acme-challenge/tok123",
                "a.example.com",
                &c,
                443
            ),
            Decision::Forward(_)
        ));
    }

    #[test]
    fn https_forwards_known_hosts_and_refuses_others() {
        let c = Challenges::default();
        match go(Listener::Https, "/x", "a.example.com", &c, 443) {
            Decision::Forward(u) => assert_eq!(u.addr(), "web-1:8080"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            go(Listener::Https, "/x", "b.example.com", &c, 443),
            Decision::NotFound
        );
    }

    #[test]
    fn no_config_means_no_routes_but_health_still_answers() {
        let empty = RouteStore::new().current();
        let c = Challenges::default();
        assert_eq!(
            decide(
                Listener::Https,
                "/",
                "a.example.com",
                &empty,
                &c,
                443,
                &Client::default()
            ),
            Decision::NotFound
        );
        assert_eq!(
            decide(
                Listener::Http,
                "/healthz",
                "",
                &empty,
                &c,
                443,
                &Client::default()
            ),
            Decision::Health(r#"{"status":"ok","config_version":0}"#.into())
        );
    }

    // ---- access rules --------------------------------------------------------

    use qalaa_core::auth::password;
    use qalaa_core::proxy_config::{Access, Cidr, Maintenance, RouteConfig, RouteEntry};

    fn b64(user: &str, pass: &str) -> String {
        use base64::Engine as _;
        let raw = format!("{user}:{pass}");
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    fn cidrs(s: &str) -> Vec<Cidr> {
        qalaa_core::proxy_config::parse_cidr_list(s).unwrap()
    }

    fn active_with(access: Access) -> std::sync::Arc<Active> {
        let cfg = RouteConfig::generate(
            1,
            &[RouteEntry {
                host: "a.example.com".into(),
                container: "web-1".into(),
                port: 8080,
                access,
            }],
        )
        .unwrap();
        let s = RouteStore::new();
        s.load_text(&cfg.render());
        s.current()
    }

    fn https(a: &Active, c: &Client<'_>) -> Decision {
        decide(
            Listener::Https,
            "/x",
            "a.example.com",
            a,
            &Challenges::default(),
            443,
            c,
        )
    }

    fn client<'a>(ip: Option<IpAddr>, authorization: Option<&'a str>) -> Client<'a> {
        Client { ip, authorization }
    }

    #[test]
    fn an_ip_allowlist_lets_in_only_listed_clients() {
        let a = active_with(Access {
            allow: cidrs("10.0.0.0/8 203.0.113.7 2001:db8::/32"),
            ..Access::default()
        });
        for ok in ["10.9.8.7", "203.0.113.7", "2001:db8::1", "::ffff:10.0.0.1"] {
            assert!(
                matches!(https(&a, &client(ip(ok), None)), Decision::Forward(_)),
                "{ok}"
            );
        }
        for bad in ["11.0.0.1", "203.0.113.8", "2001:db9::1", "192.168.1.1"] {
            assert_eq!(
                https(&a, &client(ip(bad), None)),
                Decision::Forbidden,
                "{bad}"
            );
        }
        // An unknown peer address is never let through.
        assert_eq!(https(&a, &client(None, None)), Decision::Forbidden);
        // Over HTTP the redirect leaks nothing, so the list does not apply there.
        let d = decide(
            Listener::Http,
            "/x",
            "a.example.com",
            &a,
            &Challenges::default(),
            443,
            &client(ip("11.0.0.1"), None),
        );
        assert!(matches!(d, Decision::Redirect(_)));
    }

    #[test]
    fn no_rules_means_open_as_before() {
        let a = active_with(Access::default());
        assert!(matches!(
            https(&a, &client(None, None)),
            Decision::Forward(_)
        ));
    }

    #[test]
    fn basic_auth_needs_good_credentials() {
        let auth = qalaa_core::proxy_config::BasicAuth {
            user: "ops".into(),
            hash: password::hash("correct horse battery").unwrap(),
        };
        let a = active_with(Access {
            auth: Some(auth),
            ..Access::default()
        });
        let cache = AuthCache::default();
        let run = |h: Option<&str>| finish_auth(https(&a, &client(ip("1.2.3.4"), h)), &cache);

        assert_eq!(run(None), Decision::Unauthorized, "missing");
        for bad in [
            b64("ops", "wrong password here"),
            b64("root", "correct horse battery"),
            "Basic !!".to_owned(),
            "Bearer x".to_owned(),
            String::new(),
        ] {
            assert_eq!(run(Some(&bad)), Decision::Unauthorized, "{bad}");
        }
        let good = b64("ops", "correct horse battery");
        assert!(matches!(run(Some(&good)), Decision::Forward(_)));
        // Remembered: the second check answers from the cache and still agrees.
        assert!(matches!(run(Some(&good)), Decision::Forward(_)));
        assert_eq!(
            run(Some(&b64("ops", "wrong password here"))),
            Decision::Unauthorized
        );
    }

    #[test]
    fn the_allowlist_is_checked_before_the_password() {
        let auth = qalaa_core::proxy_config::BasicAuth {
            user: "ops".into(),
            hash: password::hash("correct horse battery").unwrap(),
        };
        let a = active_with(Access {
            auth: Some(auth),
            allow: cidrs("10.0.0.0/8"),
            ..Access::default()
        });
        let good = b64("ops", "correct horse battery");
        // Right password from the wrong address is still refused, and never hashed.
        assert_eq!(
            https(&a, &client(ip("11.0.0.1"), Some(&good))),
            Decision::Forbidden
        );
        assert!(matches!(
            https(&a, &client(ip("10.0.0.1"), Some(&good))),
            Decision::Authenticate { .. }
        ));
    }

    #[test]
    fn maintenance_answers_everyone_but_the_allowed() {
        let a = active_with(Access {
            maintenance: Some(Maintenance {
                message: "back at <b>5</b> & \"soon\"".into(),
                allow: cidrs("192.0.2.0/24"),
            }),
            ..Access::default()
        });
        match https(&a, &client(ip("8.8.8.8"), None)) {
            Decision::Maintenance(html) => {
                assert!(html.contains("back at &lt;b&gt;5&lt;/b&gt; &amp; &quot;soon&quot;"));
                assert!(!html.contains("<b>5</b>"), "the message is escaped");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            https(&a, &client(None, None)),
            Decision::Maintenance(_)
        ));
        assert!(matches!(
            https(&a, &client(ip("192.0.2.9"), None)),
            Decision::Forward(_)
        ));
    }

    #[test]
    fn the_maintenance_page_without_a_message_has_no_empty_paragraph() {
        let p = maintenance_page("  ");
        assert!(p.contains("Under maintenance") && !p.contains("pre-wrap"));
        assert!(maintenance_page("x").contains("pre-wrap"));
    }
}
