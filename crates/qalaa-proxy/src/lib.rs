//! Qalaa reverse proxy. It reads one versioned route file (`routes.json`), hot-reloads it
//! after validating, redirects HTTP to HTTPS, terminates TLS with SNI and gets its
//! certificates through ACME HTTP-01. Everything it keeps is on one volume directory.
//!
//! Only the Pingora layer (`service`, `tls`) is Unix only. Pingora does not build on
//! Windows; the rest is plain Rust and is tested everywhere.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod acme;
pub mod certs;
pub mod files;
pub mod ratelimit;
pub mod router;
pub mod routes;

#[cfg(unix)]
pub mod service;
#[cfg(unix)]
pub mod tls;

pub use router::HEALTH_PATH;

/// True for the health route. Kept for callers that only need the path check.
pub fn is_health_path(path: &str) -> bool {
    path == HEALTH_PATH
}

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
