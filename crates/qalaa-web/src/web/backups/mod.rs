//! Backups, restores and databases.

pub(in crate::web) mod audit_export;
pub(in crate::web) mod backup_edit;
pub(in crate::web) mod backup_pages;
pub(in crate::web) mod backup_worker;
pub(in crate::web) mod databases;
pub(in crate::web) mod restore;
pub(in crate::web) mod s3;

use axum::Router;
use axum::routing::{get, post};

use crate::web::AppState;

pub(in crate::web) fn routes() -> Router<AppState> {
    Router::new()
        .route("/backups", get(backup_pages::get))
        .route(
            "/backups/storage",
            get(backup_pages::storage_get).post(backup_pages::storage_post),
        )
        .route("/backups/targets", post(backup_pages::add_post))
        .route(
            "/backups/targets/{id}/edit",
            get(backup_edit::get).post(backup_edit::post),
        )
        .route("/backups/targets/{id}/pause", post(backup_edit::pause_post))
        .route(
            "/backups/targets/{id}/resume",
            post(backup_edit::resume_post),
        )
        .route("/backups/targets/{id}/run", post(backup_pages::run_post))
        .route(
            "/backups/targets/{id}/drill",
            post(backup_pages::drill_post),
        )
        .route(
            "/backups/targets/{id}/remove",
            post(backup_pages::remove_post),
        )
        .route(
            "/backups/files/{id}/download",
            get(backup_pages::download_get),
        )
        .route(
            "/backups/files/{id}/restore",
            get(restore::confirm_get).post(restore::confirm_post),
        )
        .route("/backups/restores/{id}", get(restore::status_get))
        .route("/backups/audit", get(backup_pages::audit_get))
        .route("/backups/audit/run", post(backup_pages::audit_run_post))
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
}
