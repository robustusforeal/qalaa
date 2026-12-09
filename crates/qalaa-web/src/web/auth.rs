//! First-run setup, login, second factor, logout.

use std::time::Instant;

use axum::Form;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::password;
use qalaa_core::auth::token::hash_token;
use qalaa_core::auth::{normalize_username, totp};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store::{self, SetupOutcome, Stage};
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::common::{
    audit, clear_session_cookie, internal, nav, need_pending, not_found, pending_target,
    start_session, who, with_cookies,
};
use super::ctx::Ctx;
use super::html::{alert, esc, field, form, page, redirect, submit};
use super::state::AppState;

fn ip_key(cx: &Ctx) -> String {
    format!("ip:{}", cx.ip)
}

fn user_key(username: &str) -> String {
    let u: String = username
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(64)
        .collect();
    format!("user:{u}")
}

fn limited(st: &AppState, ip: &str, user: &str) -> bool {
    let now = Instant::now();
    st.ip_limiter.is_blocked(ip, now) || st.account_limiter.is_blocked(user, now)
}

/// Counts a failure on both keys and audits the moment a limit is first reached.
async fn record_failure(st: &AppState, ip: &str, user: &str, tried: &str) {
    let now = Instant::now();
    let was = limited(st, ip, user);
    st.ip_limiter.record_failure(ip, now);
    st.account_limiter.record_failure(user, now);
    if !was && limited(st, ip, user) {
        audit(
            st,
            None,
            actions::LOGIN_RATE_LIMITED,
            "login",
            Outcome::Denied,
            serde_json::json!({ "account": tried }),
        )
        .await;
    }
}

fn login_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>) -> Response {
    let l = cx.locale;
    let inner = format!(
        "{}{}{}{}",
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field(
            l,
            "login.username",
            "username",
            "text",
            "",
            "required autocomplete=\"username\""
        ),
        field(
            l,
            "login.password",
            "password",
            "password",
            "",
            "required autocomplete=\"current-password\""
        ),
        submit(l, "login.submit"),
    );
    page(
        l,
        status,
        "login.title",
        &nav(cx),
        &form("/login", &cx.csrf, &inner),
    )
}

// ---- setup -----------------------------------------------------------------

#[derive(Deserialize)]
pub struct SetupForm {
    token: String,
    username: String,
    password: String,
    confirm: String,
}

fn setup_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>) -> Response {
    let l = cx.locale;
    let inner = format!(
        "<p>{}</p>{}{}{}{}{}{}",
        esc(&t(l, "setup.intro")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field(
            l,
            "setup.token",
            "token",
            "password",
            "",
            "required autocomplete=\"off\""
        ),
        field(
            l,
            "login.username",
            "username",
            "text",
            "",
            "required autocomplete=\"username\""
        ),
        field(
            l,
            "login.password",
            "password",
            "password",
            "",
            "required autocomplete=\"new-password\""
        ),
        field(
            l,
            "password.confirm",
            "confirm",
            "password",
            "",
            "required autocomplete=\"new-password\""
        ),
        submit(l, "setup.submit"),
    );
    page(
        l,
        status,
        "setup.title",
        &nav(cx),
        &form("/setup", &cx.csrf, &inner),
    )
}

pub async fn setup_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    match store::user_count(&st.pool).await {
        Ok(0) => setup_page(&cx, StatusCode::OK, None),
        Ok(_) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("setup check failed: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn setup_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<SetupForm>,
) -> Response {
    let ik = ip_key(&cx);
    let uk = "setup".to_owned();
    match store::user_count(&st.pool).await {
        Ok(0) => {}
        Ok(_) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("setup check failed: {e}");
            return internal(cx.locale);
        }
    }
    if limited(&st, &ik, &uk) {
        return setup_page(&cx, StatusCode::TOO_MANY_REQUESTS, Some("login.too_many"));
    }
    let Ok(username) = normalize_username(&f.username) else {
        return setup_page(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("username.invalid"),
        );
    };
    if f.password != f.confirm {
        return setup_page(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("password.mismatch"),
        );
    }
    let Ok(phc) = password::hash(&f.password) else {
        return setup_page(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("password.policy"),
        );
    };
    match store::create_owner(&st.pool, &hash_token(f.token.trim()), &username, &phc).await {
        Ok(SetupOutcome::Created(id)) => {
            audit(
                &st,
                Some((id, qalaa_core::role::Role::Owner)),
                actions::SETUP_OWNER,
                "users",
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            match start_session(&st, id, Stage::PasswordOk, None).await {
                Ok(c) => with_cookies(redirect("/2fa/enrol"), &[c]),
                Err(()) => internal(cx.locale),
            }
        }
        Ok(SetupOutcome::Closed) => not_found(cx.locale),
        Ok(SetupOutcome::BadToken | SetupOutcome::UsernameTaken) => {
            record_failure(&st, &ik, &uk, "setup").await;
            audit(
                &st,
                None,
                actions::SETUP_OWNER,
                "users",
                Outcome::Failure,
                serde_json::json!({}),
            )
            .await;
            setup_page(&cx, StatusCode::UNAUTHORIZED, Some("setup.bad_token"))
        }
        Err(e) => {
            tracing::error!("create owner failed: {e}");
            internal(cx.locale)
        }
    }
}

// ---- login -----------------------------------------------------------------

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
}

pub async fn login_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Some(a) = &cx.session {
        return redirect(if a.info.stage == Stage::Full {
            "/"
        } else {
            pending_target(a)
        });
    }
    if matches!(store::user_count(&st.pool).await, Ok(0)) {
        return redirect("/setup");
    }
    login_page(&cx, StatusCode::OK, None)
}

pub async fn login_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<LoginForm>,
) -> Response {
    let ik = ip_key(&cx);
    let uk = user_key(&f.username);
    if limited(&st, &ik, &uk) {
        return login_page(&cx, StatusCode::TOO_MANY_REQUESTS, Some("login.too_many"));
    }
    let tried = uk.trim_start_matches("user:").to_owned();
    let user = match store::find_user_by_name(&st.pool, &uk["user:".len()..]).await {
        Ok(u) => u,
        Err(e) => {
            tracing::error!("login lookup failed: {e}");
            return internal(cx.locale);
        }
    };
    let ok = match &user {
        Some(u) => password::verify(&f.password, &u.password_hash),
        None => {
            password::verify_dummy(&f.password);
            false
        }
    };
    let Some(u) = user.filter(|_| ok) else {
        record_failure(&st, &ik, &uk, &tried).await;
        audit(
            &st,
            None,
            actions::LOGIN_FAILURE,
            "login",
            Outcome::Failure,
            serde_json::json!({ "account": tried, "stage": "password" }),
        )
        .await;
        return login_page(&cx, StatusCode::UNAUTHORIZED, Some("login.error"));
    };
    match start_session(&st, u.id, Stage::PasswordOk, cx.session.as_ref()).await {
        Ok(c) => {
            let to = if u.totp_enrolled {
                "/2fa/verify"
            } else {
                "/2fa/enrol"
            };
            with_cookies(redirect(to), &[c])
        }
        Err(()) => internal(cx.locale),
    }
}

// ---- second factor: verify -------------------------------------------------

#[derive(Deserialize)]
pub struct CodeForm {
    code: String,
}

fn verify_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>) -> Response {
    let l = cx.locale;
    let inner = format!(
        "<p>{}</p>{}{}{}",
        esc(&t(l, "verify.intro")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field(
            l,
            "verify.code",
            "code",
            "text",
            "",
            "required autocomplete=\"one-time-code\" inputmode=\"text\""
        ),
        submit(l, "verify.submit"),
    );
    page(
        l,
        status,
        "verify.title",
        &nav(cx),
        &form("/2fa/verify", &cx.csrf, &inner),
    )
}

pub async fn verify_get(Extension(cx): Extension<Ctx>) -> Response {
    match need_pending(&cx) {
        Ok(a) if !a.info.totp_enrolled => redirect("/2fa/enrol"),
        Ok(_) => verify_page(&cx, StatusCode::OK, None),
        Err(r) => r,
    }
}

pub async fn verify_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<CodeForm>,
) -> Response {
    let a = match need_pending(&cx) {
        Ok(a) if a.info.totp_enrolled => a,
        Ok(_) => return redirect("/2fa/enrol"),
        Err(r) => return r,
    };
    let (ik, uk) = (ip_key(&cx), user_key(&a.info.username));
    if limited(&st, &ik, &uk) {
        return verify_page(&cx, StatusCode::TOO_MANY_REQUESTS, Some("login.too_many"));
    }
    match check_second_factor(&st, a.info.user_id, &f.code).await {
        Ok(true) => {
            st.account_limiter.clear(&uk);
            audit(
                &st,
                who(a),
                actions::LOGIN_SUCCESS,
                "login",
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            match start_session(&st, a.info.user_id, Stage::Full, Some(a)).await {
                Ok(c) => with_cookies(redirect("/"), &[c]),
                Err(()) => internal(cx.locale),
            }
        }
        Ok(false) => {
            record_failure(&st, &ik, &uk, &a.info.username).await;
            audit(
                &st,
                who(a),
                actions::LOGIN_FAILURE,
                "login",
                Outcome::Failure,
                serde_json::json!({ "stage": "2fa" }),
            )
            .await;
            // Same message as a wrong password: the page never says which factor failed.
            verify_page(&cx, StatusCode::UNAUTHORIZED, Some("login.error"))
        }
        Err(()) => internal(cx.locale),
    }
}

/// A valid TOTP code (each time step usable once) or an unused recovery code.
async fn check_second_factor(st: &AppState, user: Uuid, code: &str) -> Result<bool, ()> {
    let u = store::find_user(&st.pool, user)
        .await
        .map_err(|e| tracing::error!("2fa lookup failed: {e}"))?
        .ok_or(())?;
    if let Some(sealed) = &u.totp_secret_enc {
        let secret = st
            .vault
            .open(sealed, user.as_bytes())
            .map_err(|_| tracing::error!("totp secret could not be decrypted"))?;
        if let Some(step) = totp::check_now(&secret, code, u.totp_last_step) {
            let fresh = store::advance_totp_step(&st.pool, user, step)
                .await
                .map_err(|e| tracing::error!("totp step update failed: {e}"))?;
            if fresh {
                return Ok(true);
            }
        }
    }
    store::use_recovery_code(&st.pool, user, &totp::recovery_hash(code))
        .await
        .map_err(|e| tracing::error!("recovery code check failed: {e}"))
}

// ---- second factor: enrol --------------------------------------------------

fn enrol_page(
    cx: &Ctx,
    status: StatusCode,
    secret_b32: &str,
    url: &str,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let inner = format!(
        "<p>{intro}</p><p>{sl}: <code dir=\"ltr\">{secret}</code></p><p>{ul}: <code dir=\"ltr\">{url}</code></p>{err}{code}{btn}",
        intro = esc(&t(l, "enrol.intro")),
        sl = esc(&t(l, "enrol.secret")),
        secret = esc(secret_b32),
        ul = esc(&t(l, "enrol.url")),
        url = esc(url),
        err = error_key.map(|k| alert(l, k)).unwrap_or_default(),
        code = field(
            l,
            "verify.code",
            "code",
            "text",
            "",
            "required autocomplete=\"one-time-code\" inputmode=\"numeric\""
        ),
        btn = submit(l, "enrol.submit"),
    );
    page(
        l,
        status,
        "enrol.title",
        &nav(cx),
        &form("/2fa/enrol", &cx.csrf, &inner),
    )
}

/// Generates a fresh pending secret, stores it encrypted, and renders the page.
async fn start_enrolment(
    st: &AppState,
    cx: &Ctx,
    user: Uuid,
    name: &str,
    status: StatusCode,
    err: Option<&str>,
) -> Response {
    let secret = match totp::new_secret() {
        Ok(s) => s,
        Err(_) => return internal(cx.locale),
    };
    let sealed = match st.vault.seal(&secret, user.as_bytes()) {
        Ok(s) => s,
        Err(_) => return internal(cx.locale),
    };
    match store::put_pending_totp(&st.pool, user, &sealed).await {
        Ok(true) => {}
        Ok(false) => return redirect("/"),
        Err(e) => {
            tracing::error!("pending totp store failed: {e}");
            return internal(cx.locale);
        }
    }
    let Ok(url) = totp::otpauth_url(&secret, name) else {
        return internal(cx.locale);
    };
    enrol_page(cx, status, &totp::secret_base32(&secret), &url, err)
}

pub async fn enrol_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match need_pending(&cx) {
        Ok(a) if a.info.totp_enrolled => return redirect("/2fa/verify"),
        Ok(a) => a,
        Err(r) => return r,
    };
    start_enrolment(
        &st,
        &cx,
        a.info.user_id,
        &a.info.username,
        StatusCode::OK,
        None,
    )
    .await
}

pub async fn enrol_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<CodeForm>,
) -> Response {
    let a = match need_pending(&cx) {
        Ok(a) if a.info.totp_enrolled => return redirect("/2fa/verify"),
        Ok(a) => a,
        Err(r) => return r,
    };
    let (ik, uk) = (ip_key(&cx), user_key(&a.info.username));
    if limited(&st, &ik, &uk) {
        return start_enrolment(
            &st,
            &cx,
            a.info.user_id,
            &a.info.username,
            StatusCode::TOO_MANY_REQUESTS,
            Some("login.too_many"),
        )
        .await;
    }
    let user = match store::find_user(&st.pool, a.info.user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => return redirect("/login"),
        Err(e) => {
            tracing::error!("enrol lookup failed: {e}");
            return internal(cx.locale);
        }
    };
    let step = user
        .totp_secret_enc
        .as_ref()
        .and_then(|s| st.vault.open(s, user.id.as_bytes()).ok())
        .and_then(|secret| totp::check_now(&secret, &f.code, 0));
    let Some(step) = step else {
        record_failure(&st, &ik, &uk, &a.info.username).await;
        audit(
            &st,
            who(a),
            actions::TOTP_ENROL,
            "users",
            Outcome::Failure,
            serde_json::json!({}),
        )
        .await;
        return start_enrolment(
            &st,
            &cx,
            user.id,
            &user.username,
            StatusCode::UNAUTHORIZED,
            Some("login.error"),
        )
        .await;
    };
    let Ok(codes) = totp::new_recovery_codes() else {
        return internal(cx.locale);
    };
    let hashes: Vec<[u8; 32]> = codes.iter().map(|c| totp::recovery_hash(c)).collect();
    match store::confirm_totp(&st.pool, user.id, step, &hashes).await {
        Ok(true) => {}
        Ok(false) => return redirect("/"),
        Err(e) => {
            tracing::error!("confirm totp failed: {e}");
            return internal(cx.locale);
        }
    }
    audit(
        &st,
        who(a),
        actions::TOTP_ENROL,
        "users",
        Outcome::Success,
        serde_json::json!({}),
    )
    .await;
    let cookie = match start_session(&st, user.id, Stage::Full, Some(a)).await {
        Ok(c) => c,
        Err(()) => return internal(cx.locale),
    };
    with_cookies(recovery_page(cx.locale, &codes), &[cookie])
}

fn recovery_page(l: Locale, codes: &[String]) -> Response {
    let items: String = codes
        .iter()
        .map(|c| format!("<li><code dir=\"ltr\">{}</code></li>", esc(c)))
        .collect();
    let body = format!(
        "<p>{}</p><ul>{items}</ul><p><a href=\"/\">{}</a></p>",
        esc(&t(l, "recovery.intro")),
        esc(&t(l, "recovery.continue")),
    );
    page(l, StatusCode::OK, "recovery.title", "", &body)
}

// ---- logout ----------------------------------------------------------------

pub async fn logout_post(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let Some(a) = &cx.session else {
        return redirect("/login");
    };
    if let Err(e) = store::revoke_session(&st.pool, &a.id_hash).await {
        tracing::error!("logout revoke failed: {e}");
        return internal(cx.locale);
    }
    audit(
        &st,
        who(a),
        actions::LOGOUT,
        "session",
        Outcome::Success,
        serde_json::json!({}),
    )
    .await;
    with_cookies(redirect("/login"), &[clear_session_cookie(&st)])
}
