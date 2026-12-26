//! `/settings/2fa`: an enrolled user sees how many recovery codes are left, makes new ones, or
//! moves to a new authenticator. Both ask for the password and a current code and count toward
//! the login limiter. The new authenticator secret is not stored until a code from it is
//! entered: it travels in the confirm form, sealed to this user and session, so the old one
//! keeps working until then.

use crate::html;
use qalaa_core::clock::now_secs;

use axum::Form;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::totp;
use qalaa_core::digest::hex;
use qalaa_core::i18n::t;
use qalaa_core::store::{self, NewFactor};
use serde::Deserialize;

use crate::web::actions;
use crate::web::auth::login::{
    check_second_factor, enrol_page, ip_key, recovery_page, refund, reserve, user_key,
};
use crate::web::common::{audit, internal, nav, need_full, not_found, who};
use crate::web::ctx::{Authed, Ctx};
use crate::web::hashing;
use crate::web::html::{alert, esc, field, form, page};
use crate::web::state::AppState;

/// How long a shown, not yet confirmed authenticator stays usable.
const PENDING_SECS: u64 = 600;

/// The clock as the pending secret stores it.
fn unix_secs() -> u64 {
    u64::try_from(now_secs()).unwrap_or(0)
}

/// Binds a pending secret to the user and the session that proved who they are.
fn aad(a: &Authed) -> Vec<u8> {
    [
        b"replace-totp".as_slice(),
        a.info.user_id.as_bytes(),
        &a.id_hash,
    ]
    .concat()
}

fn seal_pending(st: &AppState, a: &Authed, secret: &[u8]) -> Option<String> {
    let expires = (unix_secs() + PENDING_SECS).to_be_bytes();
    let plain = [expires.as_slice(), secret].concat();
    st.vault.seal(&plain, &aad(a)).ok().map(|s| hex(&s))
}

fn open_pending(st: &AppState, a: &Authed, pending: &str) -> Option<Vec<u8>> {
    let sealed = (0..pending.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(pending.get(i..i + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    let plain = st.vault.open(&sealed, &aad(a)).ok()?;
    let (expires, secret) = plain.split_first_chunk::<8>()?;
    (unix_secs() < u64::from_be_bytes(*expires)).then(|| secret.to_vec())
}

async fn settings_page(
    st: &AppState,
    cx: &Ctx,
    a: &Authed,
    status: StatusCode,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let body = if a.info.totp_enrolled {
        let left = match store::recovery_codes_left(&st.pool, a.info.user_id).await {
            Ok(n) => n,
            Err(e) => {
                return internal(l, format_args!("recovery code count failed: {e}"));
            }
        };
        let button = |value: &'static str, key: &str| {
            html!(
                "<button type=\"submit\" name=\"action\" value=\"{value}\">{}</button> ",
                esc(&t(l, key)),
                value = value
            )
        };
        let inner = html!(
            "{}{}{}{}",
            field(
                l,
                "password_change.current",
                "current",
                "password",
                "",
                "required autocomplete=\"current-password\""
            ),
            field(
                l,
                "verify.code",
                "code",
                "text",
                "",
                "required autocomplete=\"one-time-code\" inputmode=\"text\""
            ),
            button("codes", "two_factor.new_codes"),
            button("replace", "two_factor.replace"),
        );
        html!(
            "<p>{}</p><p>{}: <strong>{left}</strong></p>{}{}",
            esc(&t(l, "two_factor.intro")),
            esc(&t(l, "two_factor.left")),
            error_key.map(|k| alert(l, k)).unwrap_or_default(),
            form("/settings/2fa", &cx.csrf, &inner),
            left = left,
        )
    } else {
        html!("<p>{}</p>", esc(&t(l, "two_factor.none")))
    };
    page(l, status, "two_factor.title", &nav(cx), &body)
}

pub async fn get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    match need_full(&cx) {
        Ok(a) => settings_page(&st, &cx, a, StatusCode::OK, None).await,
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct ProveForm {
    action: String,
    current: String,
    code: String,
}

pub async fn post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<ProveForm>,
) -> Response {
    let a = match need_full(&cx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (replace, action) = match f.action.as_str() {
        "codes" => (false, actions::RECOVERY_CODES_NEW),
        "replace" => (true, actions::TOTP_REPLACE),
        _ => return not_found(cx.locale),
    };
    if !a.info.totp_enrolled {
        return not_found(cx.locale);
    }
    let (ik, uk) = (ip_key(&cx), user_key(&a.info.username));
    if !reserve(&st, &ik, &uk, &a.info.username).await {
        let status = StatusCode::TOO_MANY_REQUESTS;
        return settings_page(&st, &cx, a, status, Some("login.too_many")).await;
    }
    let user = match store::find_user(&st.pool, a.info.user_id).await {
        Ok(Some(u)) => u,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            refund(&st, &ik, &uk);
            return internal(cx.locale, format_args!("second factor lookup failed: {e}"));
        }
    };
    // The code is only spent once the password is right.
    let verified = if hashing::verify(&f.current, &user.password_hash).await {
        check_second_factor(&st, user.id, &f.code).await
    } else {
        Ok(false)
    };
    match verified {
        Ok(true) => refund(&st, &ik, &uk),
        Ok(false) => {
            audit(
                &st,
                who(a),
                action,
                &format!("user:{}", user.id),
                Outcome::Failure,
                serde_json::json!({ "ip": cx.ip }),
            )
            .await;
            let status = StatusCode::UNAUTHORIZED;
            return settings_page(&st, &cx, a, status, Some("login.error")).await;
        }
        Err(()) => {
            refund(&st, &ik, &uk); // a server fault is not a guess
            return internal(cx.locale, "password not checked for two-factor setup");
        }
    }
    if !replace {
        return renew(&st, &cx, a, None, action).await;
    }
    let secret = match totp::new_secret() {
        Ok(v) => v,
        Err(e) => return internal(cx.locale, format_args!("new_secret failed: {e}")),
    };
    let Some(pending) = seal_pending(&st, a, &secret) else {
        return internal(cx.locale, "pending two-factor secret not sealed");
    };
    confirm_page(&cx, a, StatusCode::OK, &secret, &pending, None)
}

fn confirm_page(
    cx: &Ctx,
    a: &Authed,
    status: StatusCode,
    secret: &[u8],
    pending: &str,
    error_key: Option<&str>,
) -> Response {
    let url = match totp::otpauth_url(secret, &a.info.username) {
        Ok(v) => v,
        Err(e) => return internal(cx.locale, format_args!("otpauth_url failed: {e}")),
    };
    let hidden = html!(
        "<input type=\"hidden\" name=\"pending\" value=\"{}\">",
        esc(pending)
    );
    enrol_page(
        cx,
        "/settings/2fa/confirm",
        &hidden,
        status,
        &totp::secret_base32(secret),
        &url,
        error_key,
    )
}

#[derive(Deserialize)]
pub struct ConfirmForm {
    pending: String,
    code: String,
}

pub async fn confirm_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<ConfirmForm>,
) -> Response {
    let a = match need_full(&cx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    // Forged, someone else's or too old: start again from the settings page.
    let Some(secret) = open_pending(&st, a, &f.pending) else {
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        return settings_page(&st, &cx, a, status, Some("two_factor.expired")).await;
    };
    let Some(step) = totp::check_now(&secret, &f.code, 0) else {
        let status = StatusCode::UNAUTHORIZED;
        return confirm_page(&cx, a, status, &secret, &f.pending, Some("login.error"));
    };
    let sealed = match st.vault.seal(&secret, a.info.user_id.as_bytes()) {
        Ok(v) => v,
        Err(e) => return internal(cx.locale, format_args!("seal failed: {e}")),
    };
    let factor = NewFactor {
        sealed: &sealed,
        step,
    };
    renew(&st, &cx, a, Some(factor), actions::TOTP_REPLACE).await
}

/// Writes the new codes (and authenticator), audits, and shows the codes once.
async fn renew(
    st: &AppState,
    cx: &Ctx,
    a: &Authed,
    factor: Option<NewFactor<'_>>,
    action: &str,
) -> Response {
    let codes = match totp::new_recovery_codes() {
        Ok(v) => v,
        Err(e) => return internal(cx.locale, format_args!("new_recovery_codes failed: {e}")),
    };
    let hashes: Vec<[u8; 32]> = codes.iter().map(|c| totp::recovery_hash(c)).collect();
    let user = a.info.user_id;
    match store::renew_second_factor(&st.pool, user, factor, &hashes, &a.id_hash).await {
        Ok(Some(ended)) => {
            audit(
                st,
                who(a),
                action,
                &format!("user:{user}"),
                Outcome::Success,
                serde_json::json!({ "other_sessions_ended": ended, "ip": cx.ip }),
            )
            .await;
            recovery_page(cx.locale, &codes)
        }
        Ok(None) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("second factor renewal failed: {e}")),
    }
}
