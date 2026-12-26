//! Authenticated panel routes (server side only).

mod actions;
mod api;
mod apps;
mod auth;
mod backups;
mod common;
mod config;
mod confirm;
mod connect;
mod ctx;
mod demo;
mod deploys;
mod domains;
mod hashing;
mod healthz;
mod home;
mod html;
mod lang_switch;
pub(crate) mod markup;
mod monitoring;
mod scope;
mod serve;
mod servers;
mod settings;
mod sidebar;
mod state;
mod tasks;

use axum::Router;
use axum::middleware;
use axum::routing::{get, post};

pub use auth::login::reset_second_factor;
pub use auth::oidc_http::{Answer, FetchError, ProviderHttp};
pub use auth::password_change::issue_reset_token;
pub use common::parent_page;
pub use config::Config;
pub use ctx::{Authed, Ctx, Side, cookie, origin_ok, pick_ip};
pub use deploys::deploy::reconcile_interrupted;
pub use healthz::probe as healthcheck;
pub use html::esc;
pub use markup::{Markup, safe};
pub use monitoring::alerts::Alerts;
pub use serve::{Limits as ServeLimits, serve};
pub use state::{AppState, Claim, Claims, Limiters, SavedLook, ScanOverrides, Wakes};

const FAVICON: &str = include_str!("../../../../docs/assets/logo.svg");

async fn favicon_get() -> impl axum::response::IntoResponse {
    (
        [
            (axum::http::header::CONTENT_TYPE, "image/svg+xml"),
            (axum::http::header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        FAVICON,
    )
}

/// Handlers only, without the context middleware. Tests inject `Ctx` directly.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/favicon.svg", get(favicon_get))
        .route("/sidebar.js", get(sidebar::script_get))
        .merge(apps::routes())
        .merge(deploys::routes())
        .merge(domains::routes())
        .merge(servers::routes())
        .merge(backups::routes())
        .merge(monitoring::routes())
        .merge(auth::routes())
        .merge(settings::routes())
        .merge(home::routes())
        // Last, so it wraps every route above: a limited user is held to the chosen apps.
        .route_layer(middleware::from_fn(scope::gate))
}

/// The push webhook and the public status page. They sit outside the session and CSRF middleware on purpose: a git
/// host has no cookie, and the HMAC signature is checked by the handler itself.
pub fn hook_routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz::get))
        .route("/hooks/git/{app}", post(deploys::hooks::git_post))
        .route("/status/{slug}", get(monitoring::status::public_get))
}

/// The panel with session, CSRF and security headers applied to every route, plus the
/// webhook route, which has its own signature check, and `/api/v1`, which accepts only a
/// bearer token and never reads a cookie.
pub fn app(state: AppState) -> Router {
    let demo = state.cfg.demo;
    // Before the layers, so an unknown address gets the same language and headers as a page.
    let router = routes()
        .fallback(unknown_path)
        .layer(middleware::from_fn_with_state(state.clone(), ctx::ctx_mw))
        .merge(hook_routes())
        .merge(api::routes())
        .with_state(state.clone());
    let look = middleware::from_fn_with_state(state.clone(), settings::appearance::look_mw);
    if demo {
        // Outside the routes, so it also covers the webhook and API ones that skip the panel
        // layer.
        return router
            .layer(middleware::from_fn_with_state(state, demo::gate_mw))
            .layer(look);
    }
    router.layer(look)
}

pub use domains::domain_recheck::Recheck as DomainRecheck;
/// One pass over the previews whose removal did not finish. The build worker starts the
/// loop that repeats it.
pub async fn remove_closing_previews(state: &AppState) {
    deploys::previews::remove_closing(state).await;
}

async fn unknown_path(
    axum::extract::Extension(cx): axum::extract::Extension<Ctx>,
) -> axum::response::Response {
    common::not_found(cx.locale)
}

/// Starts the build worker. Call once, after migrations.
pub async fn start_build_worker(state: AppState) -> Result<(), sqlx::Error> {
    let st = state.clone();
    state.tasks.worker("preview removals", move || {
        deploys::previews::retry_removals(st.clone())
    });
    deploys::build_worker::start(state).await
}

/// Starts the backup scheduler and workers. Call once, after migrations.
pub async fn start_backup_worker(state: AppState) -> Result<(), sqlx::Error> {
    backups::backup_worker::start(state).await
}

/// Starts the worker for app jobs, Docker cleanup and the server security checks. Call
/// once, after migrations.
pub async fn start_ops_worker(state: AppState) -> Result<(), sqlx::Error> {
    servers::ops_worker::start(state).await
}

/// Starts the recovery worker: takes up a recovery a stopped panel left running. Call once,
/// after migrations.
pub async fn start_recovery_worker(state: AppState) -> Result<(), sqlx::Error> {
    servers::recovery_worker::start(state).await
}

/// Sends the outgoing webhook deliveries the last stop left unsent. Call once, after
/// migrations and before any worker can create a new one.
pub async fn resume_deliveries(state: AppState) -> Result<(), sqlx::Error> {
    monitoring::outgoing::resume(&state).await
}

/// Starts the monitor: collection every minute, alert rules, retention. Call once, after
/// migrations. Also closes terminal sessions that a stopped panel left open.
pub async fn start_monitor_worker(state: AppState) -> Result<(), sqlx::Error> {
    let stale = qalaa_core::terminal::fail_interrupted(&state.pool).await?;
    if stale > 0 {
        tracing::warn!(
            "{stale} terminal session(s) were interrupted by the last stop and are closed"
        );
    }
    monitoring::monitor_notify::start_sender(state.clone());
    deploys::autorollback::resume(&state).await?;
    let st = state.clone();
    state.tasks.worker("domain checks", move || {
        domains::domain_recheck::run(st.clone())
    });
    monitoring::monitor_worker::start(state);
    Ok(())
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
    tracing::warn!("{}", setup_message(bind, &token));
    Ok(())
}

// No ':' or '=' after the word "token": the log redaction would mask the token itself.
fn setup_message(bind: &str, token: &str) -> String {
    format!("first run: open http://{bind}/setup and enter this one-time setup token -> {token}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_setup_token_survives_log_redaction() {
        let line = super::setup_message("127.0.0.1:3000", "Ab3-token_Xy9");
        assert_eq!(qalaa_core::logging::redact(&line), line);
    }
}
