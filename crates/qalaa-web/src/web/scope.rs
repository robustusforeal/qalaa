//! The gate that holds a limited user to the apps the Owner chose. It runs in front of every
//! panel route, reads the limit from the session (fresh from the database on each request) and
//! decides by path with `qalaa_core::auth::scope::check_path`: an app below `/apps/{id}` that
//! is not chosen answers 404, and any page that is not named as safe answers 403. That covers
//! pages, actions, the log socket and usage in one place, and a page added later is closed to
//! a limited user until someone opens it on purpose. A user without a limit passes untouched.

use std::time::Instant;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::ratelimit::Acquire;
use qalaa_core::auth::scope::{PathVerdict, check_path};
use qalaa_core::store::Stage;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, forbidden, not_found};
use crate::web::ctx::Ctx;
use crate::web::html::redirect;
use crate::web::state::AppState;

/// A path is attacker text; only this much of it is stored.
const MAX_RESOURCE: usize = 200;

/// True while this user still has audit rows left for refusals in the current window.
pub(super) fn may_record(st: &AppState, user: Uuid) -> bool {
    st.limits
        .scope_audit
        .try_acquire(&user.to_string(), Instant::now())
        == Acquire::Allowed
}

pub async fn gate(req: Request, next: Next) -> Response {
    let verdict = match req.extensions().get::<Ctx>() {
        Some(Ctx {
            session: Some(a),
            locale,
            ..
        }) if a.info.stage == Stage::Full => {
            let v = check_path(&a.info.scope, req.uri().path());
            if matches!(v, PathVerdict::NotFound | PathVerdict::Forbidden) {
                let path = req.uri().path();
                tracing::warn!("limited user {} was refused {path}", a.info.user_id);
                if let Some(st) = req.extensions().get::<AppState>()
                    && may_record(st, a.info.user_id)
                {
                    let resource: String = path.chars().take(MAX_RESOURCE).collect();
                    let who = Some((a.info.user_id, a.info.role));
                    audit(
                        st,
                        who,
                        actions::AUTHZ_DENIED,
                        &resource,
                        Outcome::Denied,
                        serde_json::json!({ "reason": "app_limit" }),
                    )
                    .await;
                }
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
