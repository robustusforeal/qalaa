//! What the proxy does with one request, as a pure function. The Pingora layer only turns
//! the answer into bytes on the wire, so the rules are testable on any platform.

use qalaa_core::proxy_config::Upstream;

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
}

/// `host` is already normalized. `path_and_query` starts with `/`.
pub fn decide(
    listener: Listener,
    path_and_query: &str,
    host: &str,
    active: &Active,
    challenges: &Challenges,
    https_port: u16,
) -> Decision {
    let path = path_and_query.split('?').next().unwrap_or("");
    if path == HEALTH_PATH {
        return Decision::Health(format!(
            r#"{{"status":"ok","config_version":{}}}"#,
            active.version()
        ));
    }
    let route = active.lookup(host);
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
        Listener::Https => route.map_or(Decision::NotFound, |u| Decision::Forward(u.clone())),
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
        decide(l, pq, host, &active(), c, port)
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
            decide(Listener::Https, "/", "a.example.com", &empty, &c, 443),
            Decision::NotFound
        );
        assert_eq!(
            decide(Listener::Http, "/healthz", "", &empty, &c, 443),
            Decision::Health(r#"{"status":"ok","config_version":0}"#.into())
        );
    }
}
