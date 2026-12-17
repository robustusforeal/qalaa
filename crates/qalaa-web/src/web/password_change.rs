//! `/settings/password`: any signed-in user replaces their own password. It asks for the
//! current password and a fresh second-factor code, so a stolen session alone cannot take the
//! account over. A wrong password or code gives one answer and counts toward the login limiter.
//! Success ends the user's other sessions. Neither password is ever logged or audited.

use axum::Form;
use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::password;
use qalaa_core::i18n::t;
use qalaa_core::store;
use serde::Deserialize;
use std::collections::HashMap;

use super::actions;
use super::auth::{check_second_factor, ip_key, refund, reserve, user_key};
use super::common::{audit, internal, nav, need_full, not_found, who};
use super::ctx::Ctx;
use super::html::{alert, err_if, esc, field, field_err, form, page, redirect, submit};
use super::state::AppState;

#[derive(Deserialize)]
pub struct PasswordForm {
    current: String,
    password: String,
    confirm: String,
    code: String,
}

fn password_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>, note: bool) -> Response {
    let l = cx.locale;
    let inner = format!(
        "<p>{}</p>{}{}{}{}{}{}{}",
        esc(&t(l, "password_change.intro")),
        if note {
            format!("<p>{}</p>", esc(&t(l, "password_change.done")))
        } else {
            String::new()
        },
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field(
            l,
            "password_change.current",
            "current",
            "password",
            "",
            "required autocomplete=\"current-password\""
        ),
        field_err(
            l,
            "password_change.new",
            "password",
            "password",
            "",
            "required autocomplete=\"new-password\"",
            err_if(error_key, &["password.policy"])
        ),
        field_err(
            l,
            "password.confirm",
            "confirm",
            "password",
            "",
            "required autocomplete=\"new-password\"",
            err_if(error_key, &["password.mismatch"])
        ),
        field(
            l,
            "password_change.code",
            "code",
            "text",
            "",
            "required autocomplete=\"one-time-code\" inputmode=\"text\""
        ),
        submit(l, "password_change.submit"),
    );
    page(
        l,
        status,
        "password_change.title",
        &nav(cx),
        &form("/settings/password", &cx.csrf, &inner),
    )
}

pub async fn get(
    Extension(cx): Extension<Ctx>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    match need_full(&cx) {
        Ok(_) => password_page(&cx, StatusCode::OK, None, q.contains_key("changed")),
        Err(r) => r,
    }
}

pub async fn post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<PasswordForm>,
) -> Response {
    let a = match need_full(&cx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if f.password != f.confirm {
        return password_page(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("password.mismatch"),
            false,
        );
    }
    // The limiter comes first: a blocked request must cost no Argon2 work, neither for the new
    // password nor for the current one.
    let (ik, uk) = (ip_key(&cx), user_key(&a.info.username));
    if !reserve(&st, &ik, &uk, &a.info.username).await {
        return password_page(
            &cx,
            StatusCode::TOO_MANY_REQUESTS,
            Some("login.too_many"),
            false,
        );
    }
    let Ok(phc) = password::hash(&f.password) else {
        refund(&st, &ik, &uk); // a weak new password is not a guess at the current one
        return password_page(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("password.policy"),
            false,
        );
    };
    let user = match store::find_user(&st.pool, a.info.user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            refund(&st, &ik, &uk);
            tracing::error!("password change lookup failed: {e}");
            return internal(cx.locale);
        }
    };
    // The code is only spent once the password is right.
    let verified = if password::verify(&f.current, &user.password_hash) {
        check_second_factor(&st, user.id, &f.code).await
    } else {
        Ok(false)
    };
    match verified {
        Ok(true) => {}
        Ok(false) => {
            audit(
                &st,
                who(a),
                actions::PASSWORD_CHANGE,
                &format!("user:{}", user.id),
                Outcome::Failure,
                serde_json::json!({}),
            )
            .await;
            // One message for a wrong password and a wrong code.
            return password_page(&cx, StatusCode::UNAUTHORIZED, Some("login.error"), false);
        }
        Err(()) => {
            refund(&st, &ik, &uk); // a server fault is not a guess
            return internal(cx.locale);
        }
    }
    match store::change_password(&st.pool, user.id, &user.password_hash, &phc, &a.id_hash).await {
        Ok(Some(ended)) => {
            refund(&st, &ik, &uk);
            audit(
                &st,
                who(a),
                actions::PASSWORD_CHANGE,
                &format!("user:{}", user.id),
                Outcome::Success,
                serde_json::json!({ "other_sessions_ended": ended }),
            )
            .await;
            redirect("/settings/password?changed=1")
        }
        // The password changed since it was read (another request won): nothing was written.
        Ok(None) => {
            refund(&st, &ik, &uk);
            password_page(
                &cx,
                StatusCode::CONFLICT,
                Some("password_change.stale"),
                false,
            )
        }
        Err(e) => {
            refund(&st, &ik, &uk); // a server fault is not a guess; the spent code stays spent
            tracing::error!("password change failed: {e}");
            internal(cx.locale)
        }
    }
}
