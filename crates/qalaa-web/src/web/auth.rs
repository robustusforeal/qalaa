//! First-run setup, login, second factor, logout.

use std::time::Instant;

use axum::Form;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::ratelimit::{Acquire, bucket};
use qalaa_core::auth::token::hash_token;
use qalaa_core::auth::{normalize_username, totp};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store::{self, SetupOutcome, Stage};
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::common::{
    audit, clear_session_cookie, internal, nav, need_enrol, need_pending, not_found,
    pending_target, session_cookie, start_factor_session, start_password_session, start_session,
    who, with_cookies,
};
use super::ctx::Ctx;
use super::hashing;
use super::html::{
    alert, err_if, esc, field, field_err, form, page, redirect, required_note, submit,
};
use super::state::AppState;

pub(super) fn ip_key(cx: &Ctx) -> String {
    format!("ip:{}", cx.ip)
}

pub(super) fn user_key(username: &str) -> String {
    let u: String = username
        .trim()
        .to_ascii_lowercase()
        .chars()
        .take(64)
        .collect();
    format!("user:{u}")
}

/// The account limiter's key: this account as tried from this client's network.
fn pair_key(ip: &str, user: &str) -> String {
    format!("{user}|{}", bucket(ip))
}

/// Read-only peek, only to refuse early before expensive work. The real gate is `reserve`.
fn limited(st: &AppState, ip: &str, user: &str) -> bool {
    let now = Instant::now();
    st.limits.ip.is_blocked(ip, now)
        || st.limits.account.is_blocked(&pair_key(ip, user), now)
        || st.limits.account_ceiling.is_blocked(user, now)
}

/// Reserves one attempt on both keys BEFORE the secret is checked, atomically per key,
/// so parallel guesses cannot slip past a check-then-record gap. False when blocked.
/// `label` goes to the audit log and must already be safe to store.
pub(super) async fn reserve(st: &AppState, ip: &str, user: &str, label: &str) -> bool {
    let now = Instant::now();
    let verdict = match st.limits.ip.try_acquire(ip, now) {
        Acquire::Allowed => match st.limits.account.try_acquire(&pair_key(ip, user), now) {
            Acquire::Allowed => st.limits.account_ceiling.try_acquire(user, now),
            blocked => blocked,
        },
        blocked => blocked,
    };
    match verdict {
        Acquire::Allowed => true,
        Acquire::Blocked { first } => {
            if first {
                audit(
                    st,
                    None,
                    actions::LOGIN_RATE_LIMITED,
                    "login",
                    Outcome::Denied,
                    // `ip` here is the limiter key made by `ip_key`.
                    serde_json::json!({ "account": label, "ip": ip.trim_start_matches("ip:") }),
                )
                .await;
            }
            false
        }
    }
}

/// Gives back the reserved slots after a verified success, so only failures stay counted.
pub(super) fn refund(st: &AppState, ip: &str, user: &str) {
    st.limits.ip.refund(ip);
    st.limits.account.refund(&pair_key(ip, user));
    st.limits.account_ceiling.refund(user);
}

/// A failed login must not store what the visitor typed: that is how passwords pasted
/// into the username box end up in the log. Unknown names are stored as a short digest.
fn digest_label(normalized: &str) -> String {
    let h = hash_token(normalized);
    format!("unknown:{:02x}{:02x}{:02x}{:02x}", h[0], h[1], h[2], h[3])
}

pub(super) async fn login_page(
    st: &AppState,
    cx: &Ctx,
    status: StatusCode,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let inner = format!(
        "{}{}{}{}{}",
        required_note(l),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field(
            l,
            "login.username",
            "username",
            "text",
            "",
            "required autocomplete=\"username\""
        ),
        // A wrong name or password is not told apart, so the password field carries it.
        field_err(
            l,
            "login.password",
            "password",
            "password",
            "",
            "required autocomplete=\"current-password\"",
            err_if(error_key, &["login.error"])
        ),
        submit(l, "login.submit"),
    );
    page(
        l,
        status,
        "login.title",
        &nav(cx),
        &format!(
            "{}{}{}",
            form("/login", &cx.csrf, &inner),
            oidc_entry(st, cx).await,
            demo_entry(st, cx)
        ),
    )
}

/// The company-account link, only while OIDC sign-in is switched on. A plain link: the
/// page policy allows form posts to this origin only, and the provider is another one.
async fn oidc_entry(st: &AppState, cx: &Ctx) -> String {
    match qalaa_core::oidc::store::is_enabled(&st.pool).await {
        Ok(true) => format!(
            "<p><a href=\"/login/oidc\">{}</a></p>",
            esc(&t(cx.locale, "login.oidc"))
        ),
        Ok(false) => String::new(),
        Err(e) => {
            tracing::error!("oidc switch not read: {e}");
            String::new()
        }
    }
}

/// The sign-in button of the public demo. Empty outside demo mode.
fn demo_entry(st: &AppState, cx: &Ctx) -> String {
    if !st.cfg.demo {
        return String::new();
    }
    form("/demo/enter", &cx.csrf, &submit(cx.locale, "demo.enter"))
}

/// Signs the visitor in as the built-in read-only demo user. Not a password login: the
/// demo user has no usable password.
pub async fn demo_enter_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
) -> Response {
    if !st.cfg.demo {
        return not_found(cx.locale);
    }
    let id = match store::ensure_demo_user(&st.pool).await {
        Ok(id) => id,
        Err(e) => {
            return internal(cx.locale, format_args!("demo user unavailable: {e}"));
        }
    };
    match start_session(&st, id, Stage::Full, cx.session.as_ref()).await {
        Ok(c) => with_cookies(redirect("/"), &[c]),
        Err(()) => internal(cx.locale, "demo session not started"),
    }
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
        "<p>{}</p>{}{}{}{}{}{}{}",
        esc(&t(l, "setup.intro")),
        required_note(l),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field_err(
            l,
            "setup.token",
            "token",
            "password",
            "",
            "required autocomplete=\"off\"",
            err_if(error_key, &["setup.bad_token"])
        ),
        field_err(
            l,
            "login.username",
            "username",
            "text",
            "",
            "required autocomplete=\"username\"",
            err_if(error_key, &["username.invalid"])
        ),
        field_err(
            l,
            "login.password",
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
        Err(e) => internal(cx.locale, format_args!("setup check failed: {e}")),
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
            return internal(cx.locale, format_args!("setup check failed: {e}"));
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
    let Ok(phc) = hashing::hash(&f.password).await else {
        return setup_page(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("password.policy"),
        );
    };
    if !reserve(&st, &ik, &uk, "setup").await {
        return setup_page(&cx, StatusCode::TOO_MANY_REQUESTS, Some("login.too_many"));
    }
    match store::create_owner(&st.pool, &hash_token(f.token.trim()), &username, &phc).await {
        Ok(SetupOutcome::Created(id)) => {
            refund(&st, &ik, &uk);
            audit(
                &st,
                Some((id, qalaa_core::role::Role::Owner)),
                actions::SETUP_OWNER,
                "users",
                Outcome::Success,
                serde_json::json!({ "ip": cx.ip }),
            )
            .await;
            match start_session(&st, id, Stage::Enrol, None).await {
                Ok(c) => with_cookies(redirect("/2fa/enrol"), &[c]),
                Err(()) => internal(cx.locale, "enrolment session not started"),
            }
        }
        Ok(SetupOutcome::Closed) => {
            refund(&st, &ik, &uk);
            not_found(cx.locale)
        }
        Ok(SetupOutcome::BadToken | SetupOutcome::UsernameTaken) => {
            audit(
                &st,
                None,
                actions::SETUP_OWNER,
                "users",
                Outcome::Failure,
                serde_json::json!({ "ip": cx.ip }),
            )
            .await;
            setup_page(&cx, StatusCode::UNAUTHORIZED, Some("setup.bad_token"))
        }
        Err(e) => {
            refund(&st, &ik, &uk);
            internal(cx.locale, format_args!("create owner failed: {e}"))
        }
    }
}

// ---- recovery of a locked-out account --------------------------------------

/// How long the token printed by `qalaa-web reset-2fa` can be used.
pub(super) const RECOVERY_TTL_SECS: f64 = 3600.0;

/// `qalaa-web reset-2fa --user NAME`, run on the panel host. Clears the user's second factor,
/// recovery codes and sessions, writes a system audit row, and returns the one-time token
/// that starts an enrol session on `/recover`. The password is not touched and cannot
/// enrol a factor by itself.
pub async fn reset_second_factor(pool: &sqlx::PgPool, username: &str) -> Result<String, String> {
    let username = normalize_username(username).map_err(|_| "not a valid username".to_owned())?;
    let token = qalaa_core::auth::token::new_token().map_err(|_| "no random token".to_owned())?;
    // The audit row commits with the reset: if it cannot be written nothing changes.
    let reset = store::reset_second_factor(
        pool,
        &username,
        &hash_token(&token),
        RECOVERY_TTL_SECS,
        actions::USER_2FA_RESET,
    )
    .await
    .map_err(|e| format!("database error, nothing was changed: {e}"))?;
    if reset.is_none() {
        return Err(format!("no user named '{username}'"));
    }
    Ok(token)
}

#[derive(Deserialize)]
pub struct RecoverForm {
    token: String,
    /// Empty for accounts that sign in through the company provider and have no password.
    #[serde(default)]
    password: String,
}

fn recover_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>) -> Response {
    let l = cx.locale;
    let inner = format!(
        "<p>{}</p>{}{}{}{}",
        esc(&t(l, "account_recover.intro")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field_err(
            l,
            "account_recover.token",
            "token",
            "password",
            "",
            "required autocomplete=\"off\"",
            err_if(error_key, &["account_recover.bad_token"])
        ),
        field(
            l,
            "account_recover.password",
            "password",
            "password",
            "",
            "autocomplete=\"current-password\""
        ),
        submit(l, "account_recover.submit"),
    );
    page(
        l,
        status,
        "account_recover.title",
        &nav(cx),
        &form("/recover", &cx.csrf, &inner),
    )
}

pub async fn recover_get(Extension(cx): Extension<Ctx>) -> Response {
    recover_page(&cx, StatusCode::OK, None)
}

/// Trades a one-time recovery token for an enrol-stage session, the same session the setup
/// token and an invite start. An account with a password must also give it, so a leaked
/// token alone does not take the account over once a new factor is enrolled.
pub async fn recover_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<RecoverForm>,
) -> Response {
    // Per client only. The token is 256 random bits, so guessing is hopeless, and a shared
    // key would let any visitor lock a real recovery out. A bad token keeps its slot.
    let ik = format!("recover-ip:{}", cx.ip);
    if st.limits.ip.try_acquire(&ik, Instant::now()) != Acquire::Allowed {
        return recover_page(&cx, StatusCode::TOO_MANY_REQUESTS, Some("login.too_many"));
    }
    let (Ok(id_token), Ok(csrf)) = (
        qalaa_core::auth::token::new_token(),
        qalaa_core::auth::token::new_token(),
    ) else {
        st.limits.ip.refund(&ik);
        return internal(cx.locale, "no session tokens made");
    };
    let token_hash = hash_token(f.token.trim());
    match store::enrol_token_account(&st.pool, &token_hash).await {
        // Provider-only accounts store '!', which no password matches.
        Ok(Some((user, hash))) if hash != "!" => {
            // Only a token holder reaches this key, so strangers cannot block a recovery.
            let uk = format!("recover:{user}");
            if st.limits.account.try_acquire(&uk, Instant::now()) != Acquire::Allowed {
                return recover_page(&cx, StatusCode::TOO_MANY_REQUESTS, Some("login.too_many"));
            }
            if !hashing::verify(&f.password, &hash).await {
                audit(
                    &st,
                    None,
                    actions::RECOVER_ENROL,
                    "users",
                    Outcome::Failure,
                    serde_json::json!({ "user": user.to_string() }),
                )
                .await;
                return recover_page(
                    &cx,
                    StatusCode::UNAUTHORIZED,
                    Some("account_recover.bad_token"),
                );
            }
            st.limits.account.refund(&uk);
        }
        // An unknown token is refused below, by the redemption itself.
        Ok(_) => {}
        Err(e) => {
            st.limits.ip.refund(&ik);
            return internal(cx.locale, format_args!("recovery token lookup failed: {e}"));
        }
    }
    // Token and session are stored together: a failed insert leaves the token unspent.
    let redeemed =
        store::redeem_enrol_token(&st.pool, &token_hash, &hash_token(&id_token), &csrf).await;
    match redeemed {
        Ok(Some(id)) => {
            st.limits.ip.refund(&ik);
            if let Some(p) = cx.session.as_ref()
                && let Err(e) = store::revoke_session(&st.pool, &p.id_hash).await
            {
                tracing::error!("revoke failed: {e}");
            }
            audit(
                &st,
                None,
                actions::RECOVER_ENROL,
                "users",
                Outcome::Success,
                serde_json::json!({ "user": id.to_string(), "ip": cx.ip }),
            )
            .await;
            with_cookies(redirect("/2fa/enrol"), &[session_cookie(&st, &id_token)])
        }
        Ok(None) => {
            audit(
                &st,
                None,
                actions::RECOVER_ENROL,
                "users",
                Outcome::Failure,
                serde_json::json!({ "ip": cx.ip }),
            )
            .await;
            recover_page(
                &cx,
                StatusCode::UNAUTHORIZED,
                Some("account_recover.bad_token"),
            )
        }
        Err(e) => {
            st.limits.ip.refund(&ik);
            internal(cx.locale, format_args!("recovery token check failed: {e}"))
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
    login_page(&st, &cx, StatusCode::OK, None).await
}

pub async fn login_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<LoginForm>,
) -> Response {
    let ik = ip_key(&cx);
    let uk = user_key(&f.username);
    let tried = digest_label(&uk["user:".len()..]);
    if !reserve(&st, &ik, &uk, &tried).await {
        return login_page(
            &st,
            &cx,
            StatusCode::TOO_MANY_REQUESTS,
            Some("login.too_many"),
        )
        .await;
    }
    let user = match store::find_user_by_name(&st.pool, &uk["user:".len()..]).await {
        Ok(u) => u,
        Err(e) => {
            return internal(cx.locale, format_args!("login lookup failed: {e}"));
        }
    };
    // A disabled account fails exactly like a wrong password, after the same hashing work.
    let disabled = user.as_ref().is_some_and(|u| u.disabled);
    let ok = match &user {
        Some(u) => hashing::verify(&f.password, &u.password_hash).await && !u.disabled,
        None => {
            hashing::verify_dummy(&f.password).await;
            false
        }
    };
    // The real name only when the account exists; otherwise a digest, never the raw input.
    let account = user.as_ref().map_or(tried, |u| u.username.clone());
    let Some(u) = user.filter(|_| ok) else {
        audit(
            &st,
            None,
            actions::LOGIN_FAILURE,
            "login",
            Outcome::Failure,
            serde_json::json!({ "account": account, "stage": "password", "disabled": disabled, "ip": cx.ip }),
        )
        .await;
        return login_page(&st, &cx, StatusCode::UNAUTHORIZED, Some("login.error")).await;
    };
    // A never-enrolled account can only enrol in the session born from its setup token or
    // invite. Knowing the password alone must not let anyone choose its second factor.
    if !u.totp_enrolled {
        audit(
            &st,
            None,
            actions::LOGIN_FAILURE,
            "login",
            Outcome::Failure,
            serde_json::json!({ "account": account, "stage": "not_enrolled", "ip": cx.ip }),
        )
        .await;
        // Reached only after the password verified, so naming the real cause leaks nothing.
        return login_page(
            &st,
            &cx,
            StatusCode::UNAUTHORIZED,
            Some("login.not_enrolled"),
        )
        .await;
    }
    refund(&st, &ik, &uk);
    match start_password_session(&st, u.id, &cx, &u.password_hash).await {
        Ok(c) => with_cookies(redirect("/2fa/verify"), &[c]),
        Err(()) => internal(cx.locale, "password session not started"),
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
        field_err(
            l,
            "verify.code",
            "code",
            "text",
            "",
            "required autocomplete=\"one-time-code\" inputmode=\"text\"",
            err_if(error_key, &["login.error"])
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
        Ok(a) => a,
        Err(r) => return r,
    };
    let (ik, uk) = (ip_key(&cx), user_key(&a.info.username));
    if !reserve(&st, &ik, &uk, &a.info.username).await {
        return verify_page(&cx, StatusCode::TOO_MANY_REQUESTS, Some("login.too_many"));
    }
    match check_second_factor(&st, a.info.user_id, &f.code).await {
        Ok(true) => {
            st.limits.ip.refund(&ik);
            st.limits.account.clear(&pair_key(&ik, &uk));
            st.limits.account_ceiling.refund(&uk);
            audit(
                &st,
                who(a),
                actions::LOGIN_SUCCESS,
                "login",
                Outcome::Success,
                serde_json::json!({ "ip": cx.ip }),
            )
            .await;
            match start_factor_session(&st, a.info.user_id, &cx).await {
                Ok(c) => with_cookies(redirect("/"), &[c]),
                Err(()) => internal(cx.locale, "session not started after the factor"),
            }
        }
        Ok(false) => {
            audit(
                &st,
                who(a),
                actions::LOGIN_FAILURE,
                "login",
                Outcome::Failure,
                serde_json::json!({ "stage": "2fa", "ip": cx.ip }),
            )
            .await;
            // Same message as a wrong password: the page never says which factor failed.
            verify_page(&cx, StatusCode::UNAUTHORIZED, Some("login.error"))
        }
        Err(()) => {
            refund(&st, &ik, &uk); // a server fault is not a guess
            internal(cx.locale, "second factor not checked")
        }
    }
}

/// A valid TOTP code (each time step usable once) or an unused recovery code.
pub(super) async fn check_second_factor(st: &AppState, user: Uuid, code: &str) -> Result<bool, ()> {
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

/// Inline SVG QR of the otpauth URL (no image request, so the CSP stays `default-src 'none'`).
fn qr_svg(url: &str) -> String {
    use qrcode::render::svg;
    qrcode::QrCode::new(url.as_bytes())
        .map(|c| c.render::<svg::Color>().min_dimensions(200, 200).build())
        .unwrap_or_default()
}

pub(super) fn enrol_page(
    cx: &Ctx,
    action: &str,
    hidden: &str,
    status: StatusCode,
    secret_b32: &str,
    url: &str,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let inner = format!(
        "{hidden}<p>{intro}</p><p>{sl}: <code dir=\"ltr\">{secret}</code></p><div dir=\"ltr\" class=\"qr\">{qr}</div><p>{ul}: <code dir=\"ltr\">{url}</code></p>{err}{code}{btn}",
        intro = esc(&t(l, "enrol.intro")),
        sl = esc(&t(l, "enrol.secret")),
        secret = esc(secret_b32),
        ul = esc(&t(l, "enrol.url")),
        url = esc(url),
        qr = qr_svg(url),
        err = error_key.map(|k| alert(l, k)).unwrap_or_default(),
        code = field_err(
            l,
            "verify.code",
            "code",
            "text",
            "",
            "required autocomplete=\"one-time-code\" inputmode=\"numeric\"",
            err_if(error_key, &["login.error"])
        ),
        btn = submit(l, "enrol.submit"),
    );
    page(
        l,
        status,
        "enrol.title",
        &nav(cx),
        &form(action, &cx.csrf, &inner),
    )
}

/// Renders the enrolment page. A pending secret is shown again, so a mistyped code or a reload
/// does not invalidate the QR code already scanned. A new one is made only when there is none
/// (a reset clears it) or the stored one cannot be opened.
async fn start_enrolment(
    st: &AppState,
    cx: &Ctx,
    user: Uuid,
    name: &str,
    status: StatusCode,
    err: Option<&str>,
) -> Response {
    let pending = match store::find_user(&st.pool, user).await {
        Ok(u) => u
            .filter(|u| !u.totp_enrolled)
            .and_then(|u| u.totp_secret_enc)
            .and_then(|s| st.vault.open(&s, user.as_bytes()).ok()),
        Err(e) => {
            return internal(cx.locale, format_args!("pending totp lookup failed: {e}"));
        }
    };
    let secret = match pending {
        Some(s) => s,
        None => {
            let secret = match totp::new_secret() {
                Ok(v) => v,
                Err(e) => return internal(cx.locale, format_args!("new_secret failed: {e}")),
            };
            let sealed = match st.vault.seal(&secret, user.as_bytes()) {
                Ok(v) => v,
                Err(e) => return internal(cx.locale, format_args!("seal failed: {e}")),
            };
            match store::put_pending_totp(&st.pool, user, &sealed).await {
                Ok(true) => secret,
                Ok(false) => return redirect("/"),
                Err(e) => {
                    return internal(cx.locale, format_args!("pending totp store failed: {e}"));
                }
            }
        }
    };
    let url = match totp::otpauth_url(&secret, name) {
        Ok(v) => v,
        Err(e) => return internal(cx.locale, format_args!("otpauth_url failed: {e}")),
    };
    enrol_page(
        cx,
        "/2fa/enrol",
        "",
        status,
        &totp::secret_base32(&secret),
        &url,
        err,
    )
}

pub async fn enrol_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match need_enrol(&cx) {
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
    let a = match need_enrol(&cx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (ik, uk) = (ip_key(&cx), user_key(&a.info.username));
    if !reserve(&st, &ik, &uk, &a.info.username).await {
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
            return internal(cx.locale, format_args!("enrol lookup failed: {e}"));
        }
    };
    let step = user
        .totp_secret_enc
        .as_ref()
        .and_then(|s| st.vault.open(s, user.id.as_bytes()).ok())
        .and_then(|secret| totp::check_now(&secret, &f.code, 0));
    let Some(step) = step else {
        audit(
            &st,
            who(a),
            actions::TOTP_ENROL,
            "users",
            Outcome::Failure,
            serde_json::json!({ "ip": cx.ip }),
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
    refund(&st, &ik, &uk);
    let codes = match totp::new_recovery_codes() {
        Ok(v) => v,
        Err(e) => return internal(cx.locale, format_args!("new_recovery_codes failed: {e}")),
    };
    let hashes: Vec<[u8; 32]> = codes.iter().map(|c| totp::recovery_hash(c)).collect();
    match store::confirm_totp(&st.pool, user.id, step, &hashes).await {
        Ok(true) => {}
        Ok(false) => return redirect("/"),
        Err(e) => {
            return internal(cx.locale, format_args!("confirm totp failed: {e}"));
        }
    }
    audit(
        &st,
        who(a),
        actions::TOTP_ENROL,
        "users",
        Outcome::Success,
        serde_json::json!({ "ip": cx.ip }),
    )
    .await;
    let cookie = match start_factor_session(&st, user.id, &cx).await {
        Ok(c) => c,
        Err(()) => return internal(cx.locale, "session not started after recovery"),
    };
    with_cookies(recovery_page(cx.locale, &codes), &[cookie])
}

pub(super) fn recovery_page(l: Locale, codes: &[String]) -> Response {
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
        return internal(cx.locale, format_args!("logout revoke failed: {e}"));
    }
    audit(
        &st,
        who(a),
        actions::LOGOUT,
        "session",
        Outcome::Success,
        serde_json::json!({ "ip": cx.ip }),
    )
    .await;
    with_cookies(redirect("/login"), &[clear_session_cookie(&st)])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cx() -> Ctx {
        Ctx {
            locale: Locale::En,
            csrf: "tok".into(),
            ip: String::new(),
            side: Default::default(),
            session: None,
        }
    }

    async fn body(r: Response) -> String {
        let Ok(b) = axum::body::to_bytes(r.into_body(), 1 << 20).await else {
            panic!("the body could not be read");
        };
        String::from_utf8_lossy(&b).into_owned()
    }

    #[tokio::test]
    async fn the_setup_form_ties_each_error_to_its_own_field() {
        for (key, field_name) in [
            ("setup.bad_token", "token"),
            ("username.invalid", "username"),
            ("password.policy", "password"),
            ("password.mismatch", "confirm"),
        ] {
            let h = body(setup_page(
                &cx(),
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(key),
            ))
            .await;
            assert_eq!(h.matches("aria-invalid=\"true\"").count(), 1, "{key}");
            assert!(
                h.contains(&format!("aria-describedby=\"{field_name}-err\"")),
                "{key}"
            );
            assert!(
                h.contains(&format!("<span id=\"{field_name}-err\"")),
                "{key}"
            );
            assert!(h.contains("role=\"alert\""), "the summary stays");
        }
    }

    #[tokio::test]
    async fn a_clean_setup_form_marks_nothing_and_says_what_is_required() {
        let h = body(setup_page(&cx(), StatusCode::OK, None)).await;
        assert!(!h.contains("aria-invalid") && !h.contains("aria-describedby"));
        assert!(h.contains("* required"));
        assert_eq!(h.matches("class=\"req\"").count(), 4);
    }

    #[tokio::test]
    async fn a_throttle_marks_no_field_and_err_if_picks_by_key() {
        let failed = body(setup_page(&cx(), StatusCode::OK, Some("login.too_many"))).await;
        assert!(!failed.contains("aria-invalid"), "no field owns a throttle");
        assert_eq!(
            err_if(Some("login.error"), &["login.error"]),
            Some("login.error")
        );
        assert_eq!(err_if(Some("login.too_many"), &["login.error"]), None);
        assert_eq!(err_if(None, &["login.error"]), None);
    }
}
