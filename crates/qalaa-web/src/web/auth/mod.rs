//! Sign-in, accounts and tokens.

pub(in crate::web) mod login;
pub(in crate::web) mod oidc_http;
pub(in crate::web) mod oidc_login;
pub(in crate::web) mod oidc_settings;
pub(in crate::web) mod password_change;
pub(in crate::web) mod sessions;
pub(in crate::web) mod tokens;
pub(in crate::web) mod two_factor;
pub(in crate::web) mod users;

use axum::Router;
use axum::routing::{get, post};

use crate::web::AppState;

pub(in crate::web) fn routes() -> Router<AppState> {
    Router::new()
        .route("/setup", get(login::setup_get).post(login::setup_post))
        .route(
            "/recover",
            get(login::recover_get).post(login::recover_post),
        )
        .route(
            "/reset-password",
            get(password_change::reset_get).post(password_change::reset_post),
        )
        .route("/login", get(login::login_get).post(login::login_post))
        .route("/login/oidc", get(oidc_login::start_get))
        .route("/login/oidc/callback", get(oidc_login::callback_get))
        .route(
            "/settings/oidc",
            get(oidc_settings::get).post(oidc_settings::post),
        )
        .route("/logout", post(login::logout_post))
        .route("/demo/enter", post(login::demo_enter_post))
        .route(
            "/2fa/verify",
            get(login::verify_get).post(login::verify_post),
        )
        .route("/2fa/enrol", get(login::enrol_get).post(login::enrol_post))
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
}
