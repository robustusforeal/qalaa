//! The gate that holds a limited user to the apps the Owner chose. It runs in front of every
//! panel route, reads the limit from the session (fresh from the database on each request) and
//! decides by path with `qalaa_core::auth::scope::check_path`: an app below `/apps/{id}` that
//! is not chosen answers 404, and any page that is not named as safe answers 403. That covers
//! pages, actions, the log socket and usage in one place, and a page added later is closed to
//! a limited user until someone opens it on purpose. A user without a limit passes untouched.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use qalaa_core::auth::scope::{PathVerdict, check_path};
use qalaa_core::store::Stage;

use super::common::{forbidden, not_found};
use super::ctx::Ctx;
use super::html::redirect;

pub async fn gate(req: Request, next: Next) -> Response {
    let verdict = match req.extensions().get::<Ctx>() {
        Some(Ctx {
            session: Some(a),
            locale,
            ..
        }) if a.info.stage == Stage::Full => {
            let v = check_path(&a.info.scope, req.uri().path());
            if matches!(v, PathVerdict::NotFound | PathVerdict::Forbidden) {
                tracing::warn!(
                    "limited user {} was refused {}",
                    a.info.user_id,
                    req.uri().path()
                );
            }
            (v, *locale)
        }
        _ => return next.run(req).await,
    };
    match verdict {
        (PathVerdict::Allow, _) => next.run(req).await,
        (PathVerdict::Redirect(to), _) => redirect(to),
        (PathVerdict::NotFound, l) => not_found(l),
        (PathVerdict::Forbidden, l) => forbidden(l),
    }
}
