//! Authenticated panel routes (server side only).

mod actions;
mod alerts;
mod alerts_page;
mod apps;
mod auth;
mod common;
mod ctx;
mod deploy;
mod domains;
mod html;
mod rollback;
mod secrets;
mod servers;
mod state;
mod users;

use axum::Router;
use axum::middleware;
use axum::routing::{get, post};

pub use alerts::Alerts;
pub use ctx::{Authed, Ctx, cookie, origin_ok, pick_ip};
pub use state::{AppState, Config};

/// Handlers only, without the context middleware. Tests inject `Ctx` directly.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(servers::list_get))
        .route("/setup", get(auth::setup_get).post(auth::setup_post))
        .route("/login", get(auth::login_get).post(auth::login_post))
        .route("/logout", post(auth::logout_post))
        .route("/2fa/verify", get(auth::verify_get).post(auth::verify_post))
        .route("/2fa/enrol", get(auth::enrol_get).post(auth::enrol_post))
        .route(
            "/servers/new",
            get(servers::new_get).post(servers::new_post),
        )
        .route("/servers/confirm", post(servers::confirm_post))
        .route("/servers/{id}/remove", post(servers::remove_post))
        .route("/apps", get(apps::list_get))
        .route("/apps/new", get(apps::new_get).post(apps::new_post))
        .route("/apps/{id}", get(apps::detail_get))
        .route("/apps/{id}/deploy", post(deploy::deploy_post))
        .route("/apps/{id}/rollback", post(rollback::rollback_post))
        .route("/apps/{id}/secrets", post(secrets::set_post))
        .route("/apps/{id}/secrets/delete", post(secrets::delete_post))
        .route("/alerts", get(alerts_page::get))
        .route("/alerts/test", post(alerts_page::test_post))
        .route("/apps/{id}/domains", post(domains::add_post))
        .route(
            "/apps/{id}/domains/{did}/verify",
            post(domains::verify_post),
        )
        .route(
            "/apps/{id}/domains/{did}/remove",
            post(domains::remove_post),
        )
        .route("/apps/{id}/proxy/apply", post(domains::apply_post))
        .route("/users", get(users::users_get))
        .route("/users/invite", post(users::invite_post))
        .route("/users/{id}/role", post(users::role_post))
        .route(
            "/invite/{token}",
            get(users::accept_get).post(users::accept_post),
        )
}

/// The panel with session, CSRF and security headers applied to every route.
pub fn app(state: AppState) -> Router {
    routes()
        .layer(middleware::from_fn_with_state(state.clone(), ctx::ctx_mw))
        .with_state(state)
}

/// Prints the one-time setup token while no user exists. The token is stored only as
/// a hash. This is the single place a secret is written to the log, on purpose: the
/// operator needs it once to create the Owner.
pub async fn announce_setup_token(
    pool: &sqlx::PgPool,
    bind: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if qalaa_core::store::user_count(pool).await? > 0 {
        return Ok(());
    }
    let token = qalaa_core::auth::token::new_token()?;
    qalaa_core::store::put_setup_token(pool, &qalaa_core::auth::token::hash_token(&token)).await?;
    tracing::warn!(
        "first run: open http://{bind}/setup and enter this one-time setup token: {token}"
    );
    Ok(())
}
