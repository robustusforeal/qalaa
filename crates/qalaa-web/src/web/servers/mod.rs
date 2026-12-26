//! Servers: connection, upkeep, recovery and the terminal.

pub(in crate::web) mod cleanup;
pub(in crate::web) mod containers;
pub(in crate::web) mod forget;
pub(in crate::web) mod key_rotate;
pub(in crate::web) mod ops_worker;
pub(in crate::web) mod recovery;
pub(in crate::web) mod recovery_worker;
pub(in crate::web) mod security;
pub(in crate::web) mod server_pages;
pub(in crate::web) mod terminal;

use axum::Router;
use axum::routing::{get, post};

use crate::web::AppState;

pub(in crate::web) fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(server_pages::list_get))
        .route("/servers/{id}/containers", get(containers::get))
        .route(
            "/servers/{id}/containers/adopt",
            post(containers::adopt_post),
        )
        .route(
            "/servers/new",
            get(server_pages::new_get).post(server_pages::new_post),
        )
        .route("/servers/key", get(server_pages::key_get))
        .route("/servers/key/new", post(key_rotate::create_post))
        .route("/servers/key/test", post(key_rotate::test_post))
        .route("/servers/key/switch", post(key_rotate::switch_post))
        .route("/servers/key/discard", post(key_rotate::discard_post))
        .route("/servers/confirm", post(server_pages::confirm_post))
        .route("/servers/{id}/remove", post(server_pages::remove_post))
        .route("/servers/{id}/forget", get(forget::get).post(forget::post))
        .route("/servers/{id}/builder", post(server_pages::builder_post))
        .route(
            "/servers/{id}/recover",
            get(recovery::form_get).post(recovery::confirm_post),
        )
        .route("/servers/{id}/recover/plan", post(recovery::plan_post))
        .route("/recoveries/{id}", get(recovery::status_get))
        .route(
            "/servers/{id}/edit",
            get(server_pages::edit_get).post(server_pages::edit_post),
        )
        .route(
            "/servers/{id}/edit/confirm",
            post(server_pages::edit_confirm_post),
        )
        .route("/servers/{id}/cleanup", get(cleanup::get))
        .route("/servers/{id}/cleanup/run", post(cleanup::run_post))
        .route(
            "/servers/{id}/cleanup/schedule",
            post(cleanup::schedule_post),
        )
        .route("/servers/{id}/security", get(security::get))
        .route("/servers/{id}/security/run", post(security::run_post))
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
}
