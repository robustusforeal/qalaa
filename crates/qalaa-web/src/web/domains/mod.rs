//! Domains, DNS and the proxy mode.

pub(in crate::web) mod dns;
pub(in crate::web) mod dns_http;
pub(in crate::web) mod domain_pages;
pub(in crate::web) mod domain_recheck;
pub(in crate::web) mod proxy_mode;

use axum::Router;
use axum::routing::{get, post};

use crate::web::AppState;

pub(in crate::web) fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings/dns", get(dns::get).post(dns::save_post))
        .route("/settings/dns/remove", post(dns::remove_post))
        .route("/settings/dns/check", post(dns::check_post))
        .route("/apps/{id}/domains/{did}/dns", post(dns::replace_post))
        .route(
            "/apps/{id}/domains/{did}/access",
            post(domain_pages::access_post),
        )
        .route(
            "/apps/{id}/domains/{did}/limits",
            post(domain_pages::limits_post),
        )
        .route(
            "/apps/{id}/domains/{did}/edge",
            post(domain_pages::edge_post),
        )
        .route("/apps/{id}/domains", post(domain_pages::add_post))
        .route(
            "/apps/{id}/domains/{did}/verify",
            post(domain_pages::verify_post),
        )
        .route(
            "/apps/{id}/domains/{did}/remove",
            post(domain_pages::remove_post),
        )
        .route("/apps/{id}/proxy/apply", post(domain_pages::apply_post))
        .route("/apps/{id}/proxy/mode", post(domain_pages::mode_post))
}
