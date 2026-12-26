//! The Pingora layer: two listeners (HTTP and HTTPS with SNI) sharing one route store.
//! The routing rules live in `router`; this file only turns a decision into a response.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use pingora::apps::HttpServerOptions;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::*;
use pingora::server::configuration::ServerConf;
use qalaa_core::proxy::config::Upstream;

use crate::acme::Challenges;
use crate::ratelimit::RateLimiter;
use crate::router::{
    AUTH_CHALLENGE, AUTH_FAILURE_WINDOW, AuthCache, Client, Decision, Listener, RETRY_AFTER_SECS,
    decide, finish_auth, hsts_value, throttle,
};
use crate::routes::{RouteStore, normalize_host};
use crate::tls::SniCerts;

pub struct QalaaProxy {
    pub store: Arc<RouteStore>,
    pub challenges: Arc<Challenges>,
    pub listener: Listener,
    pub https_port: u16,
    /// Shared by both listeners: a good password check counts on either.
    pub auth_cache: Arc<AuthCache>,
    /// Shared too, so a client cannot get a second bucket from the other listener.
    pub limiter: Arc<RateLimiter>,
}

fn request_host(req: &RequestHeader) -> String {
    let raw = req
        .headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| target_authority(req.raw_path()))
        .unwrap_or_default();
    normalize_host(&raw)
}

/// The authority of an absolute-form request target (`http://user@host:port/path`) with
/// the userinfo removed. Pingora keeps that authority in the raw target only, not in the
/// parsed `Uri`. Anything that is not `http://` or `https://` gives `None`.
fn target_authority(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let rest = ["http://", "https://"].into_iter().find_map(|scheme| {
        text.get(..scheme.len())
            .filter(|head| head.eq_ignore_ascii_case(scheme))
            .map(|_| &text[scheme.len()..])
    })?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    (!host.is_empty()).then(|| host.to_owned())
}
async fn respond(
    session: &mut Session,
    hsts: Option<&str>,
    status: u16,
    content_type: &'static str,
    body: String,
    extra: &[(&'static str, String)],
) -> Result<()> {
    let mut h = ResponseHeader::build(status, None)?;
    h.insert_header("Content-Type", content_type)?;
    h.insert_header("Content-Length", body.len().to_string())?;
    for (k, v) in extra {
        h.insert_header(*k, v.as_str())?;
    }
    if let Some(v) = hsts {
        h.insert_header("Strict-Transport-Security", v)?;
    }
    session.write_response_header(Box::new(h), false).await?;
    session
        .write_response_body(Some(Bytes::from(body)), true)
        .await?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "the request's checks and answers, in order; async_trait moves the lint to the impl"
)]
#[async_trait]
impl ProxyHttp for QalaaProxy {
    /// The upstream chosen for this request, and whether the request was checked with
    /// basic auth (then the credentials are not passed on), set by `request_filter`.
    type CTX = (Option<Upstream>, bool);

    fn new_ctx(&self) -> Self::CTX {
        (None, false)
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let (pq, host, ip, auth) = {
            let r = session.req_header();
            let pq = r
                .uri
                .path_and_query()
                .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
            // The TCP peer, never a header: only the proxy itself can vouch for it.
            let ip = session
                .client_addr()
                .and_then(|a| a.as_inet())
                .map(|i| i.ip());
            let auth = r
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            (pq, request_host(r), ip, auth)
        };
        let client = Client {
            ip,
            authorization: auth.as_deref(),
        };
        let mut d = decide(
            self.listener,
            &pq,
            &host,
            &self.store.current(),
            &self.challenges,
            self.https_port,
            &client,
        );
        // Before the password check, so a flood costs no Argon2 either.
        d = throttle(
            d,
            &self.store.current(),
            &host,
            &client,
            &self.limiter,
            std::time::Instant::now(),
        );
        // Answers made here (redirect, auth, rate limit, maintenance) carry HSTS too, on HTTPS only.
        let hsts = if matches!(self.listener, Listener::Https) {
            hsts_value(&self.store.current(), &host, false)
        } else {
            None
        };
        if matches!(d, Decision::Authenticate { .. }) {
            // Argon2 takes tens of milliseconds: keep it off the async workers.
            let cache = self.auth_cache.clone();
            d = tokio::task::spawn_blocking(move || finish_auth(d, &cache))
                .await
                .unwrap_or(Decision::Unauthorized);
        }
        match d {
            Decision::Forward(up) => {
                let guarded = self
                    .store
                    .current()
                    .route(&host)
                    .is_some_and(|r| r.auth.is_some());
                *ctx = (Some(up), guarded);
                return Ok(false);
            }
            Decision::Authenticate { .. } => unreachable_decision(session).await?,
            Decision::Health(body) => {
                respond(session, hsts.as_deref(), 200, "application/json", body, &[]).await?
            }
            Decision::Challenge(ka) => {
                respond(session, hsts.as_deref(), 200, "text/plain", ka, &[]).await?
            }
            Decision::Redirect(to) => {
                respond(
                    session,
                    hsts.as_deref(),
                    301,
                    "text/plain",
                    String::new(),
                    &[("Location", to)],
                )
                .await?
            }
            Decision::NotFound => {
                respond(
                    session,
                    hsts.as_deref(),
                    404,
                    "text/plain",
                    "not found\n".into(),
                    &[],
                )
                .await?
            }
            Decision::Forbidden => {
                respond(
                    session,
                    hsts.as_deref(),
                    403,
                    "text/plain",
                    "forbidden\n".into(),
                    &[],
                )
                .await?
            }
            Decision::Unauthorized => {
                let h = [("WWW-Authenticate", AUTH_CHALLENGE.to_owned())];
                respond(
                    session,
                    hsts.as_deref(),
                    401,
                    "text/plain",
                    "unauthorized\n".into(),
                    &h,
                )
                .await?
            }
            Decision::TooManyRequests => {
                let h = [("Retry-After", AUTH_FAILURE_WINDOW.as_secs().to_string())];
                respond(
                    session,
                    hsts.as_deref(),
                    429,
                    "text/plain",
                    "too many attempts\n".into(),
                    &h,
                )
                .await?
            }
            Decision::RateLimited { retry_after_secs } => {
                let h = [("Retry-After", retry_after_secs.to_string())];
                respond(
                    session,
                    hsts.as_deref(),
                    429,
                    "text/plain",
                    "too many requests\n".into(),
                    &h,
                )
                .await?
            }
            Decision::Maintenance(html) => {
                let h = [
                    ("Retry-After", RETRY_AFTER_SECS.to_string()),
                    ("Cache-Control", "no-store".to_owned()),
                ];
                respond(
                    session,
                    hsts.as_deref(),
                    503,
                    "text/html; charset=utf-8",
                    html,
                    &h,
                )
                .await?
            }
        }
        Ok(true)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let Some(up) = ctx.0.as_ref() else {
            return Error::e_explain(HTTPStatus(502), "no upstream selected");
        };
        // Resolved here, not inside HttpPeer::new, which would panic on a name that
        // does not resolve (for example a container that was just removed).
        let addr = tokio::net::lookup_host(up.addr())
            .await
            .ok()
            .and_then(|mut a| a.next());
        match addr {
            Some(a) => Ok(Box::new(HttpPeer::new(a, false, String::new()))),
            None => Error::e_explain(HTTPStatus(502), "upstream does not resolve"),
        }
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // The panel's basic auth is for the proxy only: the app never sees the password.
        if ctx.1 {
            upstream_request.remove_header("authorization");
        }
        // Overwritten, never appended: a client must not be able to forge these.
        upstream_request.insert_header("X-Forwarded-Proto", "https")?;
        let ip = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|i| i.ip().to_string());
        if let Some(ip) = ip {
            upstream_request.insert_header("X-Forwarded-For", ip)?;
        }
        Ok(())
    }

    /// Only the HTTPS listener forwards, so this only ever runs on HTTPS responses.
    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        let host = request_host(session.req_header());
        let app_sent_one = upstream_response
            .headers
            .contains_key("strict-transport-security");
        if let Some(v) = hsts_value(&self.store.current(), &host, app_sent_one) {
            upstream_response.insert_header("Strict-Transport-Security", v)?;
        }
        Ok(())
    }
}

/// `finish_auth` never leaves `Authenticate` behind; if it somehow did, fail closed.
async fn unreachable_decision(session: &mut Session) -> Result<()> {
    let h = [("WWW-Authenticate", AUTH_CHALLENGE.to_owned())];
    respond(
        session,
        None,
        401,
        "text/plain",
        "unauthorized\n".into(),
        &h,
    )
    .await
}

/// Where everything lives, from the environment.
pub struct Settings {
    pub http: String,
    pub https: String,
    pub https_port: u16,
    /// Unix socket the old process hands its listeners over on during an upgrade.
    pub upgrade_sock: String,
    /// Take the listeners from a running old process instead of binding them.
    pub upgrade: bool,
}

/// Starts both listeners and blocks. Never returns on success.
pub fn run(
    settings: &Settings,
    store: Arc<RouteStore>,
    challenges: Arc<Challenges>,
    certs: SniCerts,
) -> Result<()> {
    // Short grace periods keep SIGTERM well under docker's 10 s stop timeout.
    let conf = ServerConf {
        upgrade_sock: settings.upgrade_sock.clone(),
        grace_period_seconds: Some(5),
        graceful_shutdown_timeout_seconds: Some(2),
        ..ServerConf::default()
    };
    let opt = Opt {
        upgrade: settings.upgrade,
        ..Opt::default()
    };
    let mut server = Server::new_with_opt_and_conf(opt, conf);
    server.bootstrap();
    let auth_cache = Arc::new(AuthCache::default());
    let limiter = Arc::new(RateLimiter::default());

    let mut http = pingora::proxy::http_proxy_service(
        &server.configuration,
        QalaaProxy {
            store: store.clone(),
            challenges: challenges.clone(),
            listener: Listener::Http,
            https_port: settings.https_port,
            auth_cache: auth_cache.clone(),
            limiter: limiter.clone(),
        },
    );
    http.add_tcp(&settings.http);

    let mut https = pingora::proxy::http_proxy_service(
        &server.configuration,
        QalaaProxy {
            store,
            challenges,
            listener: Listener::Https,
            https_port: settings.https_port,
            auth_cache,
            limiter,
        },
    );
    let mut tls = pingora::listeners::tls::TlsSettings::with_callbacks(Box::new(certs))?;
    tls.enable_h2();
    // HTTP/1 has pingora's 60 s read and keep-alive timeouts; HTTP/2 has none until set.
    if let Some(app) = https.app_logic_mut() {
        let mut options = HttpServerOptions::default();
        options.h2_idle_timeout = Some(Duration::from_secs(60));
        app.server_options = Some(options);
    }
    https.add_tls_with_settings(&settings.https, None, tls);

    server.add_service(http);
    server.add_service(https);
    server.run_forever()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(target: &[u8], host: Option<&str>) -> RequestHeader {
        let mut req = RequestHeader::build("GET", target, None).unwrap();
        if let Some(h) = host {
            req.insert_header("Host", h).unwrap();
        }
        req
    }

    #[test]
    fn host_header_is_used() {
        assert_eq!(
            request_host(&request(b"/", Some("app.example.com"))),
            "app.example.com"
        );
    }

    #[test]
    fn host_header_port_is_dropped() {
        assert_eq!(
            request_host(&request(b"/", Some("app.example.com:8443"))),
            "app.example.com"
        );
    }

    #[test]
    fn host_header_is_lower_cased() {
        assert_eq!(
            request_host(&request(b"/", Some("App.Example.COM"))),
            "app.example.com"
        );
    }

    #[test]
    fn absolute_uri_is_used_when_there_is_no_host_header() {
        assert_eq!(
            request_host(&request(b"https://Api.Example.com:9000/x", None)),
            "api.example.com"
        );
    }

    #[test]
    fn target_authority_drops_userinfo_and_stops_at_the_path_end() {
        assert_eq!(
            request_host(&request(b"http://user:pw@Shop.Example.com?x=1", None)),
            "shop.example.com"
        );
        assert_eq!(
            request_host(&request(b"http://a.example.com/p@q", None)),
            "a.example.com"
        );
    }

    #[test]
    fn host_header_wins_over_the_uri_authority() {
        assert_eq!(
            request_host(&request(
                b"https://other.example.com/",
                Some("app.example.com")
            )),
            "app.example.com"
        );
    }

    #[test]
    fn neither_host_nor_authority_gives_an_empty_string() {
        assert_eq!(request_host(&request(b"/", None)), "");
    }
}
