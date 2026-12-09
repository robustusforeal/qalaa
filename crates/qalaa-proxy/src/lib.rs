//! Qalaa reverse proxy, phase 0 stub: it answers `/healthz` and has no routes yet.
//! Pingora does not build on Windows, so the proxy code is Unix only.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub const HEALTH_PATH: &str = "/healthz";

/// True for the health route. Kept outside the Pingora code so it is testable everywhere.
pub fn is_health_path(path: &str) -> bool {
    path == HEALTH_PATH
}

#[cfg(unix)]
mod service {
    use async_trait::async_trait;
    use bytes::Bytes;
    use pingora::http::ResponseHeader;
    use pingora::prelude::*;

    pub struct QalaaProxy;

    #[async_trait]
    impl ProxyHttp for QalaaProxy {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn request_filter(
            &self,
            session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<bool> {
            if !crate::is_health_path(session.req_header().uri.path()) {
                return Ok(false);
            }
            let header = ResponseHeader::build(200, None)?;
            session
                .write_response_header(Box::new(header), false)
                .await?;
            session
                .write_response_body(Some(Bytes::from_static(b"ok")), true)
                .await?;
            Ok(true)
        }

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            // No routes exist in phase 0: anything other than the health route is a 404.
            Error::e_explain(HTTPStatus(404), "no routes configured")
        }
    }

    /// Starts the proxy and blocks. Binds loopback only by default.
    pub fn run(addr: &str) -> Result<()> {
        let mut server = Server::new(None)?;
        server.bootstrap();
        let mut svc = pingora::proxy::http_proxy_service(&server.configuration, QalaaProxy);
        svc.add_tcp(addr);
        server.add_service(svc);
        server.run_forever()
    }
}

#[cfg(unix)]
pub use service::{QalaaProxy, run};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_health_path_matches() {
        assert!(is_health_path("/healthz"));
        assert!(!is_health_path("/healthz/"));
        assert!(!is_health_path("/"));
    }
}
