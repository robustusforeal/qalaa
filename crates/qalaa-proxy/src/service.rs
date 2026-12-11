//! The Pingora layer: two listeners (HTTP and HTTPS with SNI) sharing one route store.
//! The routing rules live in `router`; this file only turns a decision into a response.

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::prelude::*;
use pingora::server::configuration::ServerConf;
use qalaa_core::proxy_config::Upstream;

use crate::acme::Challenges;
use crate::router::{Decision, Listener, decide};
use crate::routes::{RouteStore, normalize_host};
use crate::tls::SniCerts;

pub struct QalaaProxy {
    pub store: Arc<RouteStore>,
    pub challenges: Arc<Challenges>,
    pub listener: Listener,
    pub https_port: u16,
}

fn request_host(req: &RequestHeader) -> String {
    let raw = req
        .headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| req.uri.host().map(str::to_owned))
        .unwrap_or_default();
    normalize_host(&raw)
}

async fn respond(
    session: &mut Session,
    status: u16,
    content_type: &'static str,
    body: String,
    location: Option<String>,
) -> Result<()> {
    let mut h = ResponseHeader::build(status, None)?;
    h.insert_header("Content-Type", content_type)?;
    h.insert_header("Content-Length", body.len().to_string())?;
    if let Some(l) = location {
        h.insert_header("Location", l)?;
    }
    session.write_response_header(Box::new(h), false).await?;
    session
        .write_response_body(Some(Bytes::from(body)), true)
        .await?;
    Ok(())
}

#[async_trait]
impl ProxyHttp for QalaaProxy {
    /// The upstream chosen for this request, set by `request_filter`.
    type CTX = Option<Upstream>;

    fn new_ctx(&self) -> Self::CTX {
        None
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let (pq, host) = {
            let r = session.req_header();
            let pq = r
                .uri
                .path_and_query()
                .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
            (pq, request_host(r))
        };
        let d = decide(
            self.listener,
            &pq,
            &host,
            &self.store.current(),
            &self.challenges,
            self.https_port,
        );
        match d {
            Decision::Forward(up) => {
                *ctx = Some(up);
                return Ok(false);
            }
            Decision::Health(body) => respond(session, 200, "application/json", body, None).await?,
            Decision::Challenge(ka) => respond(session, 200, "text/plain", ka, None).await?,
            Decision::Redirect(to) => {
                respond(session, 301, "text/plain", String::new(), Some(to)).await?
            }
            Decision::NotFound => {
                respond(session, 404, "text/plain", "not found\n".into(), None).await?
            }
        }
        Ok(true)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let Some(up) = ctx.as_ref() else {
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
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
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

    let mut http = pingora::proxy::http_proxy_service(
        &server.configuration,
        QalaaProxy {
            store: store.clone(),
            challenges: challenges.clone(),
            listener: Listener::Http,
            https_port: settings.https_port,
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
        },
    );
    let mut tls = pingora::listeners::tls::TlsSettings::with_callbacks(Box::new(certs))?;
    tls.enable_h2();
    https.add_tls_with_settings(&settings.https, None, tls);

    server.add_service(http);
    server.add_service(https);
    server.run_forever()
}
