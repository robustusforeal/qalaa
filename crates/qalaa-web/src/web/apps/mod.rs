//! Apps and what hangs off one app, and stacks.

pub(in crate::web) mod app_pages;
pub(in crate::web) mod health;
pub(in crate::web) mod import;
pub(in crate::web) mod jobs;
pub(in crate::web) mod limits;
pub(in crate::web) mod logs;
pub(in crate::web) mod logs_search;
pub(in crate::web) mod maintenance;
pub(in crate::web) mod move_app;
pub(in crate::web) mod projects;
pub(in crate::web) mod registries;
pub(in crate::web) mod secrets;
pub(in crate::web) mod stacks;
pub(in crate::web) mod templates;
pub(in crate::web) mod volumes;

use axum::Router;
use axum::routing::{get, post};

use crate::web::AppState;

pub(in crate::web) fn routes() -> Router<AppState> {
    Router::new()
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
        .route("/apps", get(app_pages::list_get))
        .route(
            "/apps/new",
            get(app_pages::new_get).post(app_pages::new_post),
        )
        .route("/apps/import", get(import::get).post(import::preview_post))
        .route("/apps/import/apply", post(import::apply_post))
        .route("/apps/templates", get(templates::list_get))
        .route("/apps/templates/{id}", get(templates::detail_get))
        .route("/apps/{id}", get(app_pages::detail_get))
        .route("/apps/logs.js", get(logs::script_get))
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
        .route("/apps/{id}/secrets/paste", post(secrets::paste_post))
        .route(
            "/apps/{id}/secrets/paste/confirm",
            post(secrets::paste_confirm_post),
        )
        .route("/apps/{id}/health", post(health::set_post))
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
        .route("/apps/{id}/secrets", post(secrets::set_post))
        .route("/apps/{id}/secrets/delete", post(secrets::delete_post))
}
