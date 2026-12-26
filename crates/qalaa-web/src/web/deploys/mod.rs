//! Builds, deploys, rollouts and what guards them.

pub(in crate::web) mod approvals;
pub(in crate::web) mod autorollback;
pub(in crate::web) mod build_worker;
pub(in crate::web) mod builds;
pub(in crate::web) mod deploy;
pub(in crate::web) mod hooks;
pub(in crate::web) mod previews;
pub(in crate::web) mod progress;
pub(in crate::web) mod restart;
pub(in crate::web) mod rollback;
pub(in crate::web) mod rollout;
pub(in crate::web) mod scan;

use axum::Router;
use axum::routing::{get, post};

use crate::web::AppState;

pub(in crate::web) fn routes() -> Router<AppState> {
    Router::new()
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
        .route("/apps/{id}/auto-rollback", post(autorollback::set_post))
        .route("/apps/{id}/scan-policy", post(scan::policy_post))
}
