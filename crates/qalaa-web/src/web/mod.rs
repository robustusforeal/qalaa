//! Authenticated panel routes (server side only).

mod actions;
mod activity;
mod alerts;
mod alerts_page;
mod api;
mod appearance;
mod approvals;
mod apps;
mod audit_export;
mod auth;
mod autorollback;
mod backup_edit;
mod backup_worker;
mod backups;
mod build_worker;
mod builds;
mod cleanup;
mod common;
mod config;
mod confirm;
mod connect;
mod containers;
mod ctx;
mod databases;
mod demo;
mod deploy;
mod dns;
mod dns_http;
mod domain_recheck;
mod domains;
mod forget;
mod hashing;
mod health;
mod healthz;
mod home;
mod home_table;
mod hooks;
mod html;
mod import;
mod jobs;
mod key_rotate;
mod lang_switch;
mod language_page;
mod limits;
mod logs;
mod logs_search;
mod maintenance;
mod monitor_notify;
mod monitor_worker;
mod monitoring;
mod move_app;
mod oidc_http;
mod oidc_login;
mod oidc_settings;
mod ops_worker;
mod outgoing;
mod password_change;
mod previews;
mod progress;
mod projects;
mod proxy_mode;
mod recovery;
mod recovery_worker;
mod registries;
mod restart;
mod restore;
mod rollback;
mod rollout;
mod s3;
mod scan;
mod scope;
mod search;
mod secrets;
mod security;
mod serve;
mod servers;
mod sessions;
mod sidebar;
mod sparkline;
mod stacks;
mod state;
mod status;
mod tasks;
mod templates;
mod terminal;
mod tokens;
mod two_factor;
mod update;
mod usage;
mod users;
mod volumes;
mod workspace;

use axum::Router;
use axum::middleware;
use axum::routing::{get, post};

pub use alerts::Alerts;
pub use auth::reset_second_factor;
pub use common::parent_page;
pub use config::Config;
pub use ctx::{Authed, Ctx, Side, cookie, origin_ok, pick_ip};
pub use deploy::reconcile_interrupted;
pub use healthz::probe as healthcheck;
pub use oidc_http::{Answer, FetchError, ProviderHttp};
pub use password_change::issue_reset_token;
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
        .route("/", get(servers::list_get))
        .route("/activity", get(activity::get))
        .route("/activity.csv", get(activity::csv_get))
        .route("/servers/{id}/containers", get(containers::get))
        .route(
            "/servers/{id}/containers/adopt",
            post(containers::adopt_post),
        )
        .route("/home", get(home::get))
        .route("/home/dismiss", post(home::dismiss_post))
        .route("/setup", get(auth::setup_get).post(auth::setup_post))
        .route("/recover", get(auth::recover_get).post(auth::recover_post))
        .route(
            "/reset-password",
            get(password_change::reset_get).post(password_change::reset_post),
        )
        .route("/login", get(auth::login_get).post(auth::login_post))
        .route("/login/oidc", get(oidc_login::start_get))
        .route("/login/oidc/callback", get(oidc_login::callback_get))
        .route(
            "/settings/oidc",
            get(oidc_settings::get).post(oidc_settings::post),
        )
        .route("/settings/dns", get(dns::get).post(dns::save_post))
        .route("/settings/dns/remove", post(dns::remove_post))
        .route("/settings/dns/check", post(dns::check_post))
        .route("/apps/{id}/domains/{did}/dns", post(dns::replace_post))
        .route("/logout", post(auth::logout_post))
        .route("/demo/enter", post(auth::demo_enter_post))
        .route("/2fa/verify", get(auth::verify_get).post(auth::verify_post))
        .route("/2fa/enrol", get(auth::enrol_get).post(auth::enrol_post))
        .route(
            "/servers/new",
            get(servers::new_get).post(servers::new_post),
        )
        .route("/servers/key", get(servers::key_get))
        .route("/servers/key/new", post(key_rotate::create_post))
        .route("/servers/key/test", post(key_rotate::test_post))
        .route("/servers/key/switch", post(key_rotate::switch_post))
        .route("/servers/key/discard", post(key_rotate::discard_post))
        .route("/servers/confirm", post(servers::confirm_post))
        .route("/servers/{id}/remove", post(servers::remove_post))
        .route("/servers/{id}/forget", get(forget::get).post(forget::post))
        .route("/servers/{id}/builder", post(servers::builder_post))
        .route(
            "/registries",
            get(registries::list_get).post(registries::add_post),
        )
        .route("/registries/{id}/delete", post(registries::delete_post))
        .route(
            "/projects",
            get(projects::list_get).post(projects::create_post),
        )
        .route("/projects/{id}", get(projects::detail_get))
        .route("/projects/{id}/environments", post(projects::env_post))
        .route("/projects/{id}/assign", post(projects::assign_post))
        .route("/apps/{id}/promote", post(projects::promote_post))
        .route(
            "/settings/update",
            get(update::get).post(update::settings_post),
        )
        .route("/settings/update/apply", post(update::apply_post))
        .route("/settings/update/history", post(update::history_post))
        .route("/settings/update/cancel", post(update::cancel_post))
        .route("/apps/{id}/progress", get(progress::get))
        .route("/apps/{id}/builds", get(builds::get))
        .route("/apps/{id}/builds/settings", post(builds::settings_post))
        .route("/apps/{id}/builds/run", post(builds::run_post))
        .route(
            "/apps/{id}/builds/{build}/cancel",
            post(builds::cancel_post),
        )
        .route("/apps/{id}/builds/detect", post(builds::detect_post))
        .route("/apps/{id}/previews", get(previews::get))
        .route(
            "/apps/{id}/previews/{number}/remove",
            post(previews::remove_post),
        )
        .route(
            "/apps/{id}/previews/settings",
            post(previews::settings_post),
        )
        .route("/backups", get(backups::get))
        .route(
            "/backups/storage",
            get(backups::storage_get).post(backups::storage_post),
        )
        .route("/backups/targets", post(backups::add_post))
        .route(
            "/backups/targets/{id}/edit",
            get(backup_edit::get).post(backup_edit::post),
        )
        .route("/backups/targets/{id}/pause", post(backup_edit::pause_post))
        .route(
            "/backups/targets/{id}/resume",
            post(backup_edit::resume_post),
        )
        .route("/backups/targets/{id}/run", post(backups::run_post))
        .route("/backups/targets/{id}/drill", post(backups::drill_post))
        .route("/backups/targets/{id}/remove", post(backups::remove_post))
        .route("/backups/files/{id}/download", get(backups::download_get))
        .route(
            "/backups/files/{id}/restore",
            get(restore::confirm_get).post(restore::confirm_post),
        )
        .route("/backups/restores/{id}", get(restore::status_get))
        .route(
            "/servers/{id}/recover",
            get(recovery::form_get).post(recovery::confirm_post),
        )
        .route("/servers/{id}/recover/plan", post(recovery::plan_post))
        .route("/recoveries/{id}", get(recovery::status_get))
        .route("/backups/audit", get(backups::audit_get))
        .route("/backups/audit/run", post(backups::audit_run_post))
        .route("/databases", get(databases::list_get))
        .route(
            "/databases/new",
            get(databases::new_get).post(databases::new_post),
        )
        .route("/databases/{id}/backup", post(databases::backup_post))
        .route(
            "/databases/{id}/delete",
            get(databases::delete_get).post(databases::delete_post),
        )
        .route("/stacks", get(stacks::list_get))
        .route("/stacks/new", get(stacks::new_get).post(stacks::new_post))
        .route("/stacks/{id}", get(stacks::detail_get))
        .route(
            "/stacks/{id}/edit",
            get(stacks::edit_get).post(stacks::edit_post),
        )
        .route("/stacks/{id}/deploy", post(stacks::deploy_post))
        .route("/stacks/{id}/stop", post(stacks::stop_post))
        .route("/stacks/{id}/restart", post(stacks::restart_post))
        .route("/stacks/{id}/logs/{service}", get(stacks::logs_get))
        .route(
            "/stacks/{id}/delete",
            get(stacks::delete_get).post(stacks::delete_post),
        )
        .route("/apps", get(apps::list_get))
        .route("/apps/new", get(apps::new_get).post(apps::new_post))
        .route("/apps/import", get(import::get).post(import::preview_post))
        .route("/apps/import/apply", post(import::apply_post))
        .route("/workspace", get(workspace::get))
        // The Form extractor has its own 2 MB default: raise it to the limit the middleware uses.
        .route(
            "/workspace/plan",
            post(workspace::plan_post).layer(axum::extract::DefaultBodyLimit::max(
                ctx::WORKSPACE_FORM_BYTES,
            )),
        )
        .route(
            "/workspace/apply",
            post(workspace::apply_post).layer(axum::extract::DefaultBodyLimit::max(
                ctx::WORKSPACE_FORM_BYTES,
            )),
        )
        .route("/apps/templates", get(templates::list_get))
        .route("/apps/templates/{id}", get(templates::detail_get))
        .route("/apps/{id}", get(apps::detail_get))
        .route("/apps/logs.js", get(logs::script_get))
        .route("/sidebar.js", get(sidebar::script_get))
        .route("/search", get(search::page_get))
        .route("/search.json", get(search::json_get))
        .route("/search.js", get(search::script_get))
        .route("/apps/{id}/logs", get(logs::logs_get))
        .route("/apps/{id}/logs/ws", get(logs::ws_get))
        .route("/apps/{id}/logs/download", get(logs::download_get))
        .route(
            "/logs/search",
            get(logs_search::get).post(logs_search::post),
        )
        .route(
            "/apps/{id}/move",
            get(move_app::form_get).post(move_app::move_post),
        )
        .route("/apps/{id}/deploy", post(deploy::deploy_post))
        .route("/apps/{id}/deploy-policy", post(approvals::policy_post))
        .route(
            "/apps/{id}/approvals/{aid}/approve",
            post(approvals::approve_post),
        )
        .route(
            "/apps/{id}/approvals/{aid}/refuse",
            post(approvals::refuse_post),
        )
        .route("/apps/{id}/rollback", post(rollback::rollback_post))
        .route("/apps/{id}/rollout/share", post(rollout::share_post))
        .route("/apps/{id}/rollout/promote", post(rollout::promote_post))
        .route("/apps/{id}/rollout/abort", post(rollout::abort_post))
        .route("/apps/{id}/restart", post(restart::restart_post))
        .route(
            "/servers/{id}/edit",
            get(servers::edit_get).post(servers::edit_post),
        )
        .route(
            "/servers/{id}/edit/confirm",
            post(servers::edit_confirm_post),
        )
        .route("/apps/{id}/secrets/paste", post(secrets::paste_post))
        .route(
            "/apps/{id}/secrets/paste/confirm",
            post(secrets::paste_confirm_post),
        )
        .route("/apps/{id}/health", post(health::set_post))
        .route("/apps/{id}/auto-rollback", post(autorollback::set_post))
        .route("/apps/{id}/scan-policy", post(scan::policy_post))
        .route("/apps/{id}/limits", post(limits::set_post))
        .route("/apps/{id}/volumes", post(volumes::add_post))
        .route("/apps/{id}/volumes/remove", post(volumes::remove_post))
        .route(
            "/apps/{id}/delete",
            get(volumes::delete_get).post(volumes::delete_post),
        )
        .route("/apps/{id}/maintenance", post(maintenance::set_post))
        .route("/apps/{id}/jobs", post(jobs::add_post))
        .route("/apps/{id}/jobs/{job}/run", post(jobs::run_post))
        .route("/apps/{id}/jobs/{job}/toggle", post(jobs::toggle_post))
        .route("/apps/{id}/jobs/{job}/delete", post(jobs::delete_post))
        .route("/servers/{id}/cleanup", get(cleanup::get))
        .route("/servers/{id}/cleanup/run", post(cleanup::run_post))
        .route(
            "/servers/{id}/cleanup/schedule",
            post(cleanup::schedule_post),
        )
        .route("/servers/{id}/security", get(security::get))
        .route("/servers/{id}/security/run", post(security::run_post))
        .route(
            "/apps/{id}/domains/{did}/access",
            post(domains::access_post),
        )
        .route(
            "/apps/{id}/domains/{did}/limits",
            post(domains::limits_post),
        )
        .route("/apps/{id}/domains/{did}/edge", post(domains::edge_post))
        .route("/apps/{id}/secrets", post(secrets::set_post))
        .route("/apps/{id}/secrets/delete", post(secrets::delete_post))
        .route("/alerts", get(alerts_page::get))
        .route("/alerts/test", post(alerts_page::test_post))
        .route("/alerts/webhook", post(alerts_page::webhook_post))
        .route("/alerts/webhook/test", post(alerts_page::webhook_test_post))
        .route(
            "/alerts/webhook/delete",
            post(alerts_page::webhook_delete_post),
        )
        .route(
            "/settings/appearance",
            get(appearance::get).post(appearance::post),
        )
        .route("/alerts/channels/{kind}", post(alerts_page::channel_post))
        .route(
            "/alerts/channels/{kind}/test",
            post(alerts_page::channel_test_post),
        )
        .route(
            "/alerts/channels/{kind}/delete",
            post(alerts_page::channel_delete_post),
        )
        .route("/monitoring", get(monitoring::overview_get))
        .route(
            "/monitoring/rules",
            get(monitoring::rules_get).post(monitoring::rules_add_post),
        )
        .route(
            "/monitoring/rules/{id}/toggle",
            post(monitoring::rule_toggle_post),
        )
        .route(
            "/monitoring/rules/{id}/delete",
            post(monitoring::rule_delete_post),
        )
        .route("/monitoring/history", get(monitoring::history_get))
        .route("/monitoring/mutes", post(monitoring::mute_post))
        .route(
            "/monitoring/mutes/{id}/delete",
            post(monitoring::unmute_post),
        )
        .route("/monitoring/usage", get(usage::ranking_get))
        .route("/apps/{id}/usage", get(usage::app_get))
        .route(
            "/integrations/webhooks",
            get(outgoing::get).post(outgoing::add_post),
        )
        .route(
            "/integrations/webhooks/{id}/edit",
            post(outgoing::edit_post),
        )
        .route(
            "/integrations/webhooks/{id}/test",
            post(outgoing::test_post),
        )
        .route(
            "/integrations/webhooks/{id}/delete",
            post(outgoing::delete_post),
        )
        .route(
            "/integrations/webhooks/deliveries/{id}/resend",
            post(outgoing::resend_post),
        )
        .route("/status", get(status::admin_get).post(status::admin_post))
        .route("/terminal", get(terminal::servers_get))
        .route("/terminal/term.js", get(terminal::script_get))
        .route("/terminal/reauth", post(terminal::reauth_post))
        .route("/terminal/{id}", get(terminal::containers_get))
        .route("/terminal/{id}/{name}", get(terminal::terminal_get))
        .route("/terminal/{id}/{name}/ws", get(terminal::ws_get))
        .route("/terminal-sessions", get(terminal::sessions_get))
        .route("/terminal-sessions/{id}", get(terminal::replay_get))
        .route("/terminal-sessions/{id}/cast", get(terminal::cast_get))
        .route(
            "/terminal-sessions/{id}/delete",
            post(terminal::recording_delete_post),
        )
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
        .route("/apps/{id}/proxy/mode", post(domains::mode_post))
        .route(
            "/settings/tokens",
            get(tokens::get).post(tokens::create_post),
        )
        .route("/settings/tokens/{id}/revoke", post(tokens::revoke_post))
        .route("/settings/2fa", get(two_factor::get).post(two_factor::post))
        .route("/settings/2fa/confirm", post(two_factor::confirm_post))
        .route("/settings/sessions", get(sessions::get))
        .route(
            "/settings/sessions/end-others",
            post(sessions::end_others_post),
        )
        .route("/settings/sessions/{handle}/end", post(sessions::end_post))
        .route(
            "/settings/language",
            get(language_page::get).post(language_page::post),
        )
        .route(
            "/settings/password",
            get(password_change::get).post(password_change::post),
        )
        .route("/users", get(users::users_get))
        .route("/users/invite", post(users::invite_post))
        .route(
            "/users/invites/{id}/revoke",
            post(users::invite_revoke_post),
        )
        .route("/users/{id}/role", post(users::role_post))
        .route("/users/{id}/disable", post(users::disable_post))
        .route("/users/{id}/enable", post(users::enable_post))
        .route("/users/{id}/reset-2fa", post(users::reset_2fa_post))
        .route(
            "/users/{id}/reset-password",
            post(users::reset_password_post),
        )
        .route("/users/{id}/email", post(users::email_post))
        .route(
            "/users/{id}/apps",
            get(users::apps_get).post(users::apps_post),
        )
        .route(
            "/invite/{token}",
            get(users::accept_get).post(users::accept_post),
        )
        // Last, so it wraps every route above: a limited user is held to the chosen apps.
        .route_layer(middleware::from_fn(scope::gate))
}

/// The push webhook and the public status page. They sit outside the session and CSRF middleware on purpose: a git
/// host has no cookie, and the HMAC signature is checked by the handler itself.
pub fn hook_routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(healthz::get))
        .route("/hooks/git/{app}", post(hooks::git_post))
        .route("/status/{slug}", get(status::public_get))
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
    let look = middleware::from_fn_with_state(state.clone(), appearance::look_mw);
    if demo {
        // Outside the routes, so it also covers the webhook and API ones that skip the panel
        // layer.
        return router
            .layer(middleware::from_fn_with_state(state, demo::gate_mw))
            .layer(look);
    }
    router.layer(look)
}

pub use domain_recheck::Recheck as DomainRecheck;
/// One pass over the previews whose removal did not finish. The build worker starts the
/// loop that repeats it.
pub async fn remove_closing_previews(state: &AppState) {
    previews::remove_closing(state).await;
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
        previews::retry_removals(st.clone())
    });
    build_worker::start(state).await
}

/// Starts the backup scheduler and workers. Call once, after migrations.
pub async fn start_backup_worker(state: AppState) -> Result<(), sqlx::Error> {
    backup_worker::start(state).await
}

/// Starts the worker for app jobs, Docker cleanup and the server security checks. Call
/// once, after migrations.
pub async fn start_ops_worker(state: AppState) -> Result<(), sqlx::Error> {
    ops_worker::start(state).await
}

/// Starts the recovery worker: takes up a recovery a stopped panel left running. Call once,
/// after migrations.
pub async fn start_recovery_worker(state: AppState) -> Result<(), sqlx::Error> {
    recovery_worker::start(state).await
}

/// Sends the outgoing webhook deliveries the last stop left unsent. Call once, after
/// migrations and before any worker can create a new one.
pub async fn resume_deliveries(state: AppState) -> Result<(), sqlx::Error> {
    outgoing::resume(&state).await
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
    monitor_notify::start_sender(state.clone());
    autorollback::resume(&state).await?;
    let st = state.clone();
    state
        .tasks
        .worker("domain checks", move || domain_recheck::run(st.clone()));
    monitor_worker::start(state);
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
