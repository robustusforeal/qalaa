//! What the proxy does with one request, as a pure function. The Pingora layer only turns
//! the answer into bytes on the wire, so the rules are testable on any platform.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use qalaa_core::digest::sha256_hex;
use qalaa_core::proxy::access as proxy_access;
use qalaa_core::proxy::config::{BasicAuth, Route, Upstream};
use qalaa_core::ratelimit::{Acquire, FailureLimiter};

use crate::acme::Challenges;
use crate::ratelimit::{RateLimiter, Verdict};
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
/// Password checks running at once. Each costs about 19 MiB.
const AUTH_HASH_SLOTS: usize = 4;

/// Wrong-credential attempts one client address may make per window before it is
/// answered 429 without any hashing.
pub const AUTH_MAX_FAILURES: usize = 10;
pub const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthResult {
    Ok,
    Bad,
    /// Too many recent failures from this address: refused before Argon2 ran.
    TooMany,
}

/// Remembers successful basic auth checks, keyed by the stored hash and the exact header,
/// and limits failed attempts per client address. Changing the password changes the hash,
/// so the old entries stop matching at once.
pub struct AuthCache {
    ok: Mutex<HashMap<String, Instant>>,
    failures: FailureLimiter,
    slots: Arc<Semaphore>,
}

impl Default for AuthCache {
    fn default() -> Self {
        Self::new(AUTH_MAX_FAILURES, AUTH_FAILURE_WINDOW)
    }
}

impl AuthCache {
    pub fn new(max_failures: usize, window: Duration) -> Self {
        Self {
            ok: Mutex::default(),
            failures: FailureLimiter::new(max_failures, window),
            slots: Arc::new(Semaphore::new(AUTH_HASH_SLOTS)),
        }
    }

    fn key(auth: &BasicAuth, header: &str) -> String {
        sha256_hex(format!("{}\0{header}", auth.hash))
    }

    fn remembered(&self, key: &str, now: Instant) -> bool {
        let map = self
            .ok
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(key).is_some_and(|t| *t > now)
    }

    pub fn check(&self, ip: Option<IpAddr>, auth: &BasicAuth, header: Option<&str>) -> AuthResult {
        let Some(h) = header else {
            return AuthResult::Bad;
        };
        let key = Self::key(auth, h);
        let now = Instant::now();
        if self.remembered(&key, now) {
            return AuthResult::Ok;
        }
        // The slot is taken before the hash runs, so parallel guesses cannot slip past.
        let who = ip.map_or_else(|| "unknown".to_owned(), |i| i.to_canonical().to_string());
        if matches!(
            self.failures.try_acquire(&who, now),
            Acquire::Blocked { .. }
        ) {
            return AuthResult::TooMany;
        }
        if !proxy_access::check(auth, header) {
            return AuthResult::Bad;
        }
        self.failures.refund(&who);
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
        AuthResult::Ok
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
    /// 403: the client address is blocked, or is not in the domain's allowlist.
    Forbidden,
    /// 429 with `Retry-After`: this client is over the domain's request rate.
    RateLimited {
        retry_after_secs: u64,
    },
    /// 401 with a `WWW-Authenticate: Basic` challenge.
    Unauthorized,
    /// 429: too many wrong passwords from this address.
    TooManyRequests,
    /// 503 with `Retry-After` and this HTML page.
    Maintenance(String),
    /// The credentials are present and must be checked (slow, Argon2) before forwarding.
    /// Finish it with `finish_auth`, off the async worker.
    Authenticate {
        upstream: Upstream,
        auth: BasicAuth,
        header: String,
        ip: Option<IpAddr>,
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

/// The version of the app this request goes to. Without a rollout that is the only one.
fn pick(route: &Route, ip: Option<IpAddr>) -> Upstream {
    static TURN: AtomicU64 = AtomicU64::new(0);
    let Some(c) = &route.canary else {
        return route.upstream.clone();
    };
    let slot = match ip {
        Some(ip) if c.sticky => {
            let mut h = DefaultHasher::new();
            // Hashed with the container, so each rollout tries a different set of clients.
            (ip, c.upstream.addr()).hash(&mut h);
            h.finish() % 100
        }
        // 37 has no factor in common with 100: every 100 requests fill each slot once,
        // spread out instead of the first `percent` in a row.
        _ => TURN.fetch_add(1, Ordering::Relaxed).wrapping_mul(37) % 100,
    };
    if slot < u64::from(c.percent) {
        c.upstream.clone()
    } else {
        route.upstream.clone()
    }
}

/// Runs the access rules of a route in order: address allowlist, maintenance, then
/// credentials. The cheap checks come first so a denied client never costs a hash.
fn gate(route: &Route, client: &Client<'_>) -> Decision {
    let in_list = |list: &[qalaa_core::proxy::config::Cidr]| {
        client
            .ip
            .is_some_and(|ip| list.iter().any(|c| c.contains(ip)))
    };
    if in_list(&route.block) || (!route.allow.is_empty() && !in_list(&route.allow)) {
        return Decision::Forbidden;
    }
    if let Some(m) = &route.maintenance
        && !in_list(&m.allow)
    {
        return Decision::Maintenance(maintenance_page(&m.message));
    }
    let upstream = pick(route, client.ip);
    match (&route.auth, client.authorization) {
        (None, _) => Decision::Forward(upstream),
        (Some(_), None) => Decision::Unauthorized,
        (Some(a), Some(h)) => Decision::Authenticate {
            upstream,
            auth: a.clone(),
            header: h.to_owned(),
            ip: client.ip,
        },
    }
}

/// Charges a request that is about to be served (forwarded, or waiting for its password
/// check) to the domain's rate limit. Refused, blocked and maintenance answers cost no
/// token, and a route without a limit or a client without an address is never limited.
pub fn throttle(
    d: Decision,
    active: &Active,
    host: &str,
    client: &Client<'_>,
    limiter: &RateLimiter,
    now: Instant,
) -> Decision {
    if !matches!(d, Decision::Forward(_) | Decision::Authenticate { .. }) {
        return d;
    }
    let (Some(rate), Some(ip)) = (active.route(host).and_then(|r| r.rate), client.ip) else {
        return d;
    };
    match limiter.check(host, ip, &rate, now) {
        Verdict::Allowed => d,
        Verdict::Limited { retry_after_secs } => Decision::RateLimited { retry_after_secs },
    }
}

/// Turns `Authenticate` into `Forward` or `Unauthorized`. Anything else passes through.
pub fn finish_auth(d: Decision, cache: &AuthCache) -> Decision {
    match d {
        Decision::Authenticate {
            upstream,
            auth,
            header,
            ip,
        } => match cache.check(ip, &auth, Some(&header)) {
            AuthResult::Ok => Decision::Forward(upstream),
            AuthResult::Bad => Decision::Unauthorized,
            AuthResult::TooMany => Decision::TooManyRequests,
        },
        other => other,
    }
}

/// `finish_auth` off the async workers, with only a few hashing at once. A remembered check
/// does not wait in that queue.
pub async fn authenticate(d: Decision, cache: Arc<AuthCache>) -> Decision {
    let Decision::Authenticate { auth, header, .. } = &d else {
        return d;
    };
    let slot = if cache.remembered(&AuthCache::key(auth, header), Instant::now()) {
        None
    } else {
        cache.slots.clone().acquire_owned().await.ok()
    };
    // The slot goes with the thread: a request that is dropped does not free it early.
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        finish_auth(d, &cache)
    })
    .await
    .unwrap_or(Decision::Unauthorized)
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
    let route = active.route(host);
    // Only for hosts nothing is routed to: a routed host's `/healthz` belongs to its app.
    if path == HEALTH_PATH && route.is_none() {
        return Decision::Health(format!(
            r#"{{"status":"ok","config_version":{}}}"#,
            active.version()
        ));
    }
    match listener {
        Listener::Http => {
            if let Some(token) = path.strip_prefix(ACME_PREFIX) {
                return challenges
                    .get(token)
                    .map_or(Decision::NotFound, Decision::Challenge);
            }
            // A redirecting host goes straight to its target on HTTPS: one hop, not two.
            route.map_or(Decision::NotFound, |r| {
                let to = r.redirect.as_deref().unwrap_or(host);
                Decision::Redirect(https_url(to, https_port, path_and_query))
            })
        }
        Listener::Https => route.map_or(Decision::NotFound, |r| match r.redirect.as_deref() {
            Some(to) => Decision::Redirect(https_url(to, https_port, path_and_query)),
            None => gate(r, client),
        }),
    }
}

/// `host` is a configured hostname, so it is safe to put in a header.
fn https_url(host: &str, https_port: u16, path_and_query: &str) -> String {
    if https_port == 443 {
        format!("https://{host}{path_and_query}")
    } else {
        format!("https://{host}:{https_port}{path_and_query}")
    }
}

/// The `Strict-Transport-Security` value to add to a response the app sent for `host`.
/// Never replaces one the app set itself. Only the HTTPS listener forwards, so the HTTP
/// redirect never carries it.
pub fn hsts_value(active: &Active, host: &str, app_sent_one: bool) -> Option<String> {
    if app_sent_one {
        return None;
    }
    active
        .route(host)
        .and_then(|r| r.hsts)
        .map(|n| format!("max-age={n}"))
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
    fn health_answers_on_both_listeners_for_unrouted_hosts_with_the_version() {
        let c = Challenges::default();
        for l in [Listener::Http, Listener::Https] {
            for host in ["unknown.example.com", ""] {
                assert_eq!(
                    go(l, "/healthz?x=1", host, &c, 443),
                    Decision::Health(r#"{"status":"ok","config_version":7}"#.into())
                );
            }
            assert_eq!(
                go(l, "/healthz/", "unknown.example.com", &c, 443),
                Decision::NotFound
            );
        }
    }

    #[test]
    fn health_of_a_routed_host_is_the_apps_and_passes_the_same_gates() {
        let c = Challenges::default();
        for path in ["/healthz", "/healthz?x=1"] {
            assert_eq!(
                go(Listener::Https, path, "a.example.com", &c, 443),
                go(Listener::Https, "/", "a.example.com", &c, 443)
            );
            assert!(matches!(
                go(Listener::Https, path, "a.example.com", &c, 443),
                Decision::Forward(_)
            ));
            assert!(matches!(
                go(Listener::Http, path, "a.example.com", &c, 443),
                Decision::Redirect(_)
            ));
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

    use qalaa_core::passhash;
    use qalaa_core::proxy::config::{Access, Cidr, Maintenance, RouteConfig, RouteEntry};

    fn rand_pw() -> String {
        use std::hash::{BuildHasher, Hasher};
        let s = std::collections::hash_map::RandomState::new();
        let mut a = s.build_hasher();
        a.write_u8(1);
        let mut b = s.build_hasher();
        b.write_u8(2);
        format!("{:016x}{:016x}", a.finish(), b.finish())
    }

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
        qalaa_core::proxy::config::parse_cidr_list(s).unwrap()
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

    fn active_pair(main: Access, www: Access) -> std::sync::Arc<Active> {
        let entry = |host: &str, access| RouteEntry {
            host: host.into(),
            container: "web-1".into(),
            port: 8080,
            access,
        };
        let cfg = RouteConfig::generate(
            1,
            &[entry("example.com", main), entry("www.example.com", www)],
        )
        .unwrap();
        let s = RouteStore::new();
        s.load_text(&cfg.render());
        s.current()
    }

    #[test]
    fn a_redirecting_host_answers_301_on_http_and_https_with_path_and_query() {
        let a = active_pair(
            Access::default(),
            Access {
                redirect: Some("example.com".into()),
                // The rules of the redirecting host do not apply: nothing is served.
                allow: cidrs("10.0.0.0/8"),
                ..Access::default()
            },
        );
        let c = Challenges::default();
        let go = |l, port| {
            decide(
                l,
                "/p/q?x=1",
                "www.example.com",
                &a,
                &c,
                port,
                &Client::default(),
            )
        };
        let want = Decision::Redirect("https://example.com/p/q?x=1".into());
        assert_eq!(go(Listener::Https, 443), want);
        assert_eq!(go(Listener::Http, 443), want);
        assert_eq!(
            go(Listener::Http, 8443),
            Decision::Redirect("https://example.com:8443/p/q?x=1".into())
        );
        // The target itself is served as before.
        assert!(matches!(
            decide(
                Listener::Https,
                "/",
                "example.com",
                &a,
                &c,
                443,
                &Client::default()
            ),
            Decision::Forward(_)
        ));
    }

    #[test]
    fn hsts_is_added_only_when_set_and_never_over_the_apps_own() {
        let a = active_pair(
            Access {
                hsts: Some(31_536_000),
                ..Access::default()
            },
            Access::default(),
        );
        assert_eq!(
            hsts_value(&a, "example.com", false).as_deref(),
            Some("max-age=31536000")
        );
        assert_eq!(hsts_value(&a, "example.com", true), None);
        assert_eq!(hsts_value(&a, "www.example.com", false), None);
        assert_eq!(hsts_value(&a, "unknown.example.com", false), None);
        // Plain HTTP only redirects, so no response there can carry the header.
        let c = Challenges::default();
        assert!(matches!(
            decide(
                Listener::Http,
                "/",
                "example.com",
                &a,
                &c,
                443,
                &Client::default()
            ),
            Decision::Redirect(_)
        ));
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
    fn a_blocked_client_gets_403_even_when_the_allowlist_would_let_it_in() {
        let a = active_with(Access {
            allow: cidrs("10.0.0.0/8"),
            block: cidrs("10.1.0.0/16 2001:db8::/32"),
            ..Access::default()
        });
        assert!(matches!(
            https(&a, &client(ip("10.2.0.1"), None)),
            Decision::Forward(_)
        ));
        for bad in ["10.1.2.3", "::ffff:10.1.2.3", "11.0.0.1"] {
            assert_eq!(
                https(&a, &client(ip(bad), None)),
                Decision::Forbidden,
                "{bad}"
            );
        }
        let open = active_with(Access {
            block: cidrs("2001:db8::/32 203.0.113.9"),
            ..Access::default()
        });
        for bad in ["2001:db8::5", "203.0.113.9"] {
            assert_eq!(https(&open, &client(ip(bad), None)), Decision::Forbidden);
        }
        assert!(matches!(
            https(&open, &client(ip("203.0.113.10"), None)),
            Decision::Forward(_)
        ));
        // Without a peer address nothing can match the block list.
        assert!(matches!(
            https(&open, &client(None, None)),
            Decision::Forward(_)
        ));
    }

    #[test]
    fn the_rate_limit_answers_429_per_client_and_costs_nothing_when_unset() {
        use qalaa_core::proxy::config::RateLimit;
        let a = active_with(Access {
            rate: Some(RateLimit { rps: 1, burst: 2 }),
            ..Access::default()
        });
        let l = RateLimiter::default();
        let t = Instant::now();
        let go = |addr: &str| {
            let c = client(ip(addr), None);
            throttle(https(&a, &c), &a, "a.example.com", &c, &l, t)
        };
        assert!(matches!(go("203.0.113.1"), Decision::Forward(_)));
        assert!(matches!(go("203.0.113.1"), Decision::Forward(_)));
        assert_eq!(
            go("203.0.113.1"),
            Decision::RateLimited {
                retry_after_secs: 1
            }
        );
        assert!(matches!(go("203.0.113.2"), Decision::Forward(_)));

        // Refused answers are passed on untouched and take no token.
        let blocked = active_with(Access {
            block: cidrs("203.0.113.1"),
            rate: Some(RateLimit { rps: 1, burst: 1 }),
            ..Access::default()
        });
        let c = client(ip("203.0.113.1"), None);
        for _ in 0..3 {
            let d = throttle(https(&blocked, &c), &blocked, "a.example.com", &c, &l, t);
            assert_eq!(d, Decision::Forbidden);
        }

        let plain = active_with(Access::default());
        let c = client(ip("203.0.113.1"), None);
        for _ in 0..50 {
            let d = throttle(https(&plain, &c), &plain, "a.example.com", &c, &l, t);
            assert!(matches!(d, Decision::Forward(_)));
        }
        // No peer address, no limit: nothing to key a bucket on.
        let none = client(None, None);
        for _ in 0..5 {
            let d = throttle(https(&a, &none), &a, "a.example.com", &none, &l, t);
            assert!(matches!(d, Decision::Forward(_)));
        }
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
        let (pw, wrong) = (rand_pw(), rand_pw());
        let auth = qalaa_core::proxy::config::BasicAuth {
            user: "ops".into(),
            hash: passhash::hash(&pw).unwrap(),
        };
        let a = active_with(Access {
            auth: Some(auth),
            ..Access::default()
        });
        let cache = AuthCache::default();
        let run = |h: Option<&str>| finish_auth(https(&a, &client(ip("1.2.3.4"), h)), &cache);

        assert_eq!(run(None), Decision::Unauthorized, "missing");
        for bad in [
            b64("ops", &wrong),
            b64("root", &pw),
            "Basic !!".to_owned(),
            "Bearer x".to_owned(),
            String::new(),
        ] {
            assert_eq!(run(Some(&bad)), Decision::Unauthorized, "{bad}");
        }
        let good = b64("ops", &pw);
        assert!(matches!(run(Some(&good)), Decision::Forward(_)));
        // Remembered: the second check answers from the cache and still agrees.
        assert!(matches!(run(Some(&good)), Decision::Forward(_)));
        assert_eq!(run(Some(&b64("ops", &wrong))), Decision::Unauthorized);
    }

    #[test]
    fn the_allowlist_is_checked_before_the_password() {
        let pw = rand_pw();
        let auth = qalaa_core::proxy::config::BasicAuth {
            user: "ops".into(),
            hash: passhash::hash(&pw).unwrap(),
        };
        let a = active_with(Access {
            auth: Some(auth),
            allow: cidrs("10.0.0.0/8"),
            ..Access::default()
        });
        let good = b64("ops", &pw);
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

    #[tokio::test]
    async fn only_new_password_checks_wait_for_a_slot() {
        let pw = rand_pw();
        let auth = qalaa_core::proxy::config::BasicAuth {
            user: "ops".into(),
            hash: passhash::hash(&pw).unwrap(),
        };
        let a = active_with(Access {
            auth: Some(auth),
            ..Access::default()
        });
        let cache = Arc::new(AuthCache::default());
        let ask = |h: &str| authenticate(https(&a, &client(ip("1.2.3.4"), Some(h))), cache.clone());
        let good = b64("ops", &pw);
        assert!(matches!(ask(&good).await, Decision::Forward(_)));

        let all = u32::try_from(AUTH_HASH_SLOTS).unwrap();
        let busy = cache.slots.clone().acquire_many_owned(all).await.unwrap();
        assert!(matches!(ask(&good).await, Decision::Forward(_)));
        let bad = b64("ops", &rand_pw());
        let mut queued = std::pin::pin!(ask(&bad));
        let early = tokio::time::timeout(Duration::from_millis(200), &mut queued).await;
        assert!(early.is_err(), "no free slot, so it waits");
        drop(busy);
        assert_eq!(queued.await, Decision::Unauthorized);
    }

    #[test]
    fn repeated_wrong_passwords_get_429_without_hashing_and_per_address() {
        let (pw, wrong) = (rand_pw(), rand_pw());
        let auth = qalaa_core::proxy::config::BasicAuth {
            user: "ops".into(),
            hash: passhash::hash(&pw).unwrap(),
        };
        let a = active_with(Access {
            auth: Some(auth),
            ..Access::default()
        });
        let cache = AuthCache::new(3, Duration::from_secs(60));
        let bad = b64("ops", &wrong);
        let good = b64("ops", &pw);
        let from = |addr: &str, h: &str| finish_auth(https(&a, &client(ip(addr), Some(h))), &cache);
        for _ in 0..3 {
            assert_eq!(from("1.2.3.4", &bad), Decision::Unauthorized);
        }
        // Blocked now: even the right password is refused, and quickly (no Argon2).
        let t = Instant::now();
        assert_eq!(from("1.2.3.4", &bad), Decision::TooManyRequests);
        assert_eq!(from("1.2.3.4", &good), Decision::TooManyRequests);
        assert!(t.elapsed() < Duration::from_millis(20), "no hash may run");
        // Another address is not affected, and a good login there does not count.
        assert!(matches!(from("5.6.7.8", &good), Decision::Forward(_)));
        assert_eq!(from("5.6.7.8", &bad), Decision::Unauthorized);
    }

    fn canary_route(percent: u8, sticky: bool) -> Route {
        let text = format!(
            r#"{{"version":1,"routes":[{{"host":"a.example.com","upstream":"web-1:80","canary":{{"upstream":"web-2:80","percent":{percent},"sticky":{sticky}}}}}]}}"#
        );
        let s = crate::routes::RouteStore::new();
        s.load_text(&text);
        let Some(r) = s.current().route("a.example.com").cloned() else {
            panic!("the route loads");
        };
        r
    }

    #[test]
    fn a_rollout_splits_requests_by_share() {
        let r = canary_route(10, false);
        let new = (0..1000)
            .filter(|_| pick(&r, ip("203.0.113.7")).addr() == "web-2:80")
            .count();
        // Other tests may take turns from the shared counter meanwhile.
        assert!((60..=140).contains(&new), "{new}");
    }

    #[test]
    fn a_sticky_rollout_keeps_a_client_on_one_version() {
        let r = canary_route(50, true);
        let mut seen = std::collections::HashSet::new();
        for n in 0..200 {
            let client = ip(&format!("203.0.113.{n}"));
            let first = pick(&r, client).addr();
            assert_eq!(pick(&r, client).addr(), first);
            seen.insert(first);
        }
        assert_eq!(seen.len(), 2, "both versions get clients");
    }
}
