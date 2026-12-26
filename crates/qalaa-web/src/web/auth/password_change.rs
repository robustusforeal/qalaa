//! `/settings/password`: any signed-in user replaces their own password. It asks for the
//! current password and a fresh second-factor code, so a stolen session alone cannot take the
//! account over. A wrong password or code gives one answer and counts toward the login limiter.
//! Success ends the user's other sessions. Neither password is ever logged or audited.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::normalize_username;
use qalaa_core::auth::token::{hash_token, new_token};
use qalaa_core::i18n::t;
use qalaa_core::store;
use serde::Deserialize;
use std::collections::HashMap;
use std::time::Instant;

use crate::web::actions;
use crate::web::auth::login::{check_second_factor, ip_key, refund, reserve, user_key};
use crate::web::common::{audit, internal, nav, need_full, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::hashing;
use crate::web::html::{alert, err_if, esc, field, field_err, form, page, redirect, submit};
use crate::web::state::AppState;
use qalaa_core::auth::ratelimit::Acquire;

#[derive(Deserialize)]
pub struct PasswordForm {
    current: String,
    password: String,
    confirm: String,
    code: String,
}

fn password_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>, note: bool) -> Response {
    let l = cx.locale;
    let inner = html!(
        "<p>{}</p>{}{}{}{}{}{}{}",
        esc(&t(l, "password_change.intro")),
        if note {
            html!("<p>{}</p>", esc(&t(l, "password_change.done")))
        } else {
            Markup::default()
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
    let Ok(phc) = hashing::hash(&f.password).await else {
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
            return internal(
                cx.locale,
                format_args!("password change lookup failed: {e}"),
            );
        }
    };
    // The code is only spent once the password is right.
    let verified = if hashing::verify(&f.current, &user.password_hash).await {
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
            return internal(cx.locale, "current password not checked");
        }
    }
    match store::change_password(&st.pool, user.id, &user.password_hash, &phc, &a.id_hash).await {
        Ok(Some((ended, revoked))) => {
            refund(&st, &ik, &uk);
            audit(
                &st,
                who(a),
                actions::PASSWORD_CHANGE,
                &format!("user:{}", user.id),
                Outcome::Success,
                serde_json::json!({ "other_sessions_ended": ended, "api_tokens_revoked": revoked }),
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
            internal(cx.locale, format_args!("password change failed: {e}"))
        }
    }
}

// ---- forgotten password ------------------------------------------------------

/// How long a password reset token can be used.
pub(in crate::web) const RESET_TTL_SECS: f64 = 3600.0;

/// `qalaa-web reset-password --user NAME`, run on the panel host. Writes an audit row and
/// returns the one-time token for `/reset-password`. Nothing else changes until it is used.
pub async fn issue_reset_token(pool: &sqlx::PgPool, username: &str) -> Result<String, String> {
    let username = normalize_username(username).map_err(|_| "not a valid username".to_owned())?;
    let db = |e: sqlx::Error| format!("database error, nothing was changed: {e}");
    let token = new_token().map_err(|_| "no random token".to_owned())?;
    let user = store::find_user_by_name(pool, &username)
        .await
        .map_err(db)?
        .ok_or_else(|| format!("no user named '{username}'"))?;
    store::issue_password_reset(
        pool,
        user.id,
        None,
        &hash_token(&token),
        RESET_TTL_SECS,
        actions::PASSWORD_RESET,
    )
    .await
    .map_err(db)?
    .ok_or_else(|| {
        format!("'{username}' is disabled or signs in through the company provider only")
    })?;
    Ok(token)
}

#[derive(Deserialize)]
pub struct ResetForm {
    token: String,
    password: String,
    confirm: String,
}

fn reset_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>) -> Response {
    let l = cx.locale;
    let secret = |label, name, extra, errors: &[&str]| {
        field_err(
            l,
            label,
            name,
            "password",
            "",
            extra,
            err_if(error_key, errors),
        )
    };
    let new = "required autocomplete=\"new-password\"";
    let inner = html!(
        "<p>{}</p>{}{}{}{}{}",
        esc(&t(l, "password_reset.intro")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        secret(
            "password_reset.token",
            "token",
            "required autocomplete=\"off\"",
            &["password_reset.bad_token"]
        ),
        secret("password_change.new", "password", new, &["password.policy"]),
        secret("password.confirm", "confirm", new, &["password.mismatch"]),
        submit(l, "password_reset.submit"),
    );
    page(
        l,
        status,
        "password_reset.title",
        &nav(cx),
        &form("/reset-password", &cx.csrf, &inner),
    )
}

pub async fn reset_get(Extension(cx): Extension<Ctx>) -> Response {
    reset_page(&cx, StatusCode::OK, None)
}

/// Trades a one-time reset token for a new password. It never signs anyone in: the second
/// factor is still asked for at the next sign-in.
pub async fn reset_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<ResetForm>,
) -> Response {
    if f.password != f.confirm {
        return reset_page(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("password.mismatch"),
        );
    }
    // Per client only, like `/recover`: the token cannot be guessed, and a shared key would
    // let any visitor lock a real reset out. A bad token keeps its slot.
    let ik = format!("reset-ip:{}", cx.ip);
    if st.limits.ip.try_acquire(&ik, Instant::now()) != Acquire::Allowed {
        return reset_page(&cx, StatusCode::TOO_MANY_REQUESTS, Some("login.too_many"));
    }
    let Ok(phc) = hashing::hash(&f.password).await else {
        st.limits.ip.refund(&ik);
        return reset_page(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("password.policy"),
        );
    };
    let redeemed = store::redeem_password_reset(
        &st.pool,
        &hash_token(f.token.trim()),
        &phc,
        &cx.ip.to_string(),
        actions::PASSWORD_RESET_USED,
    )
    .await;
    let l = cx.locale;
    match redeemed {
        Ok(Some(_)) => {
            st.limits.ip.refund(&ik);
            let body = html!(
                "<p>{}</p><p><a href=\"/login\">{}</a></p>",
                esc(&t(l, "password_reset.done")),
                esc(&t(l, "error.sign_in")),
            );
            page(l, StatusCode::OK, "password_reset.title", &nav(&cx), &body)
        }
        Ok(None) => {
            audit(
                &st,
                None,
                actions::PASSWORD_RESET_USED,
                "users",
                Outcome::Failure,
                serde_json::json!({ "ip": cx.ip }),
            )
            .await;
            reset_page(
                &cx,
                StatusCode::UNAUTHORIZED,
                Some("password_reset.bad_token"),
            )
        }
        Err(e) => {
            st.limits.ip.refund(&ik);
            internal(l, format_args!("password reset failed: {e}"))
        }
    }
}
