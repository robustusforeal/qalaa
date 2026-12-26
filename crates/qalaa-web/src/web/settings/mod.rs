//! Panel settings.

pub(in crate::web) mod appearance;
pub(in crate::web) mod language_page;
pub(in crate::web) mod update;
pub(in crate::web) mod workspace;

use axum::Router;
use axum::routing::{get, post};

use crate::web::AppState;
use crate::web::ctx;

pub(in crate::web) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/settings/update",
            get(update::get).post(update::settings_post),
        )
        .route("/settings/update/apply", post(update::apply_post))
        .route("/settings/update/history", post(update::history_post))
        .route("/settings/update/cancel", post(update::cancel_post))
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
        .route(
            "/settings/appearance",
            get(appearance::get).post(appearance::post),
        )
        .route(
            "/settings/language",
            get(language_page::get).post(language_page::post),
        )
}
