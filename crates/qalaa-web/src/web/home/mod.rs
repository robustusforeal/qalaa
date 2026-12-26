//! The home page and search.

pub(in crate::web) mod home_page;
pub(in crate::web) mod home_table;
pub(in crate::web) mod search;

use axum::Router;
use axum::routing::{get, post};

use crate::web::AppState;

pub(in crate::web) fn routes() -> Router<AppState> {
    Router::new()
        .route("/home", get(home_page::get))
        .route("/home/dismiss", post(home_page::dismiss_post))
        .route("/search", get(search::page_get))
        .route("/search.json", get(search::json_get))
        .route("/search.js", get(search::script_get))
}
