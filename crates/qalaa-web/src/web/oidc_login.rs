//! Sign in with an OpenID Connect provider: the redirect out and the callback in. The
//! flow is the authorization code flow with PKCE (S256), `state` and `nonce`. A verified
//! login creates the same session as a password plus second factor login; see docs/oidc.md.

use qalaa_core::clock::now_secs;
use std::collections::HashMap;
use std::time::Instant;

use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::ratelimit::Acquire;
use qalaa_core::i18n::t;
use qalaa_core::oidc::flow::{FLOW_TTL_SECS, Flow};
use qalaa_core::oidc::rules::{Decision, Existing, decide, resolve_role};
use qalaa_core::oidc::store::{self, Login, sync_role};
use qalaa_core::oidc::token::{Expect, Identity, MAX_GROUPS, parse_jwks, verify_id_token};
use qalaa_core::oidc::{Endpoints, TokenAuth, discovery_url, parse_discovery};
use qalaa_core::role::Role;
use qalaa_core::store::Stage;

use super::actions;
use super::auth::{ip_key, login_page, refund, reserve};
use super::common::{audit, internal, not_found, start_session_checked, with_cookies};
use super::ctx::Ctx;
use super::html::{esc, page, redirect};
use super::oidc_http::{self, MAX_DOCUMENT, MAX_TOKEN_RESPONSE};
use super::outgoing;
use super::state::{AppState, OidcFake};

const FLOW_COOKIE: &str = "qalaa_oidc";
const CALLBACK: &str = "/login/oidc/callback";

/// Lax, because the provider sends the browser back with a cross-site navigation, which a
/// Strict cookie would not survive. Scoped to the login path and gone after ten minutes.
fn flow_cookie(value: &str, secure: bool, max_age: i64) -> String {
    let mut c = format!(
        "{FLOW_COOKIE}={value}; Path=/login/oidc; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    );
    if secure {
        c.push_str("; Secure");
    }
    c
}

/// `scheme://host/login/oidc/callback` from the request. The provider only accepts the
/// addresses registered with it, so a forged Host header gains nothing.
fn redirect_uri(st: &AppState, headers: &HeaderMap) -> Option<String> {
    let host = headers.get(header::HOST)?.to_str().ok()?;
    let ok = !host.is_empty()
        && host.len() <= 255
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    let scheme = if st.cfg.cookie_secure {
        "https"
    } else {
        "http"
    };
    ok.then(|| format!("{scheme}://{host}{CALLBACK}"))
}

/// Why a login did not happen, kept for the audit. The visitor always sees the same text.
async fn refuse(
    st: &AppState,
    cx: &Ctx,
    reason: &str,
    email: Option<&str>,
    status: StatusCode,
) -> Response {
    audit(
        st,
        None,
        actions::LOGIN_FAILURE,
        "login",
        Outcome::Failure,
        serde_json::json!({ "method": "oidc", "reason": reason, "account": email, "ip": cx.ip }),
    )
    .await;
    let r = login_page(st, cx, status, Some("login.oidc_error")).await;
    with_cookies(r, &[flow_cookie("", st.cfg.cookie_secure, 0)])
}

fn faked(fake: &OidcFake, url: &str) -> Result<Vec<u8>, &'static str> {
    fake(url).ok_or(oidc_http::FetchError::Network.code())
}

async fn fetch(st: &AppState, url: &str) -> Result<Vec<u8>, &'static str> {
    match &st.oidc_fake {
        Some(f) => faked(f, url),
        None => oidc_http::get(url, MAX_DOCUMENT)
            .await
            .map_err(oidc_http::FetchError::code),
    }
}

async fn endpoints(st: &AppState, login: &Login) -> Result<Endpoints, &'static str> {
    let doc = fetch(st, &discovery_url(&login.stored.issuer)).await?;
    parse_discovery(&doc, &login.stored.issuer).map_err(|_| "discovery_invalid")
}

/// GET /login/oidc: sends the visitor to the provider.
pub async fn start_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    headers: HeaderMap,
) -> Response {
    let login = match store::load_login(&st.pool, &st.vault).await {
        Ok(Some(l)) => l,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("oidc settings not read: {e}"));
        }
    };
    // Each start costs a request to the provider, so starts are counted and never refunded.
    let key = format!("oidc-start:{}", cx.ip);
    if let Acquire::Blocked { first } = st.ip_limiter.try_acquire(&key, Instant::now()) {
        if first {
            audit(
                &st,
                None,
                actions::LOGIN_RATE_LIMITED,
                "login",
                Outcome::Denied,
                serde_json::json!({ "method": "oidc", "account": "oidc", "ip": cx.ip }),
            )
            .await;
        }
        return login_page(
            &st,
            &cx,
            StatusCode::TOO_MANY_REQUESTS,
            Some("login.too_many"),
        )
        .await;
    }
    let Some(uri) = redirect_uri(&st, &headers) else {
        return refuse(&st, &cx, "bad_host", None, StatusCode::BAD_REQUEST).await;
    };
    let ep = match endpoints(&st, &login).await {
        Ok(e) => e,
        Err(why) => return refuse(&st, &cx, why, None, StatusCode::BAD_GATEWAY).await,
    };
    let (flow, challenge) = match Flow::new(&uri, now_secs()) {
        Ok(v) => v,
        Err(e) => return internal(cx.locale, format_args!("new failed: {e}")),
    };
    let Some(sealed) = flow.seal(&st.vault) else {
        return internal(cx.locale, "sign-in flow not sealed");
    };
    let query = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", login.stored.client_id.as_str()),
        ("redirect_uri", uri.as_str()),
        ("scope", login.stored.scopes.as_str()),
        ("state", flow.state.as_str()),
        ("nonce", flow.nonce.as_str()),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    let query = match query {
        Ok(v) => v,
        Err(e) => return internal(cx.locale, format_args!("query failed: {e}")),
    };
    let sep = if ep.authorization.contains('?') {
        '&'
    } else {
        '?'
    };
    let r = redirect(&format!("{}{sep}{query}", ep.authorization));
    with_cookies(
        r,
        &[flow_cookie(&sealed, st.cfg.cookie_secure, FLOW_TTL_SECS)],
    )
}

/// The tokens' answer: only the ID token is used. The access token is never read.
fn id_token_of(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    v["id_token"].as_str().map(str::to_owned)
}

async fn identity_of(
    st: &AppState,
    login: &Login,
    ep: &Endpoints,
    flow: &Flow,
    code: &str,
) -> Result<Identity, &'static str> {
    let secret = login.client_secret.expose();
    let client_id = login.stored.client_id.as_str();
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", flow.redirect_uri.as_str()),
        ("code_verifier", flow.verifier.as_str()),
    ];
    let basic = match ep.token_auth {
        TokenAuth::Basic => Some((client_id, secret)),
        TokenAuth::Post => {
            form.push(("client_id", client_id));
            form.push(("client_secret", secret));
            None
        }
    };
    let answer = match &st.oidc_fake {
        Some(f) => faked(f, &ep.token)?,
        None => oidc_http::post_form(&ep.token, &form, basic, MAX_TOKEN_RESPONSE)
            .await
            .map_err(|e| e.code())?,
    };
    let token = id_token_of(&answer).ok_or("token_response_invalid")?;
    let keys = fetch(st, &ep.jwks).await?;
    let jwks = parse_jwks(&keys).map_err(|_| "jwks_invalid")?;
    verify_id_token(
        &token,
        &jwks,
        &Expect {
            issuer: &login.stored.issuer,
            client_id: &login.stored.client_id,
            nonce: &flow.nonce,
            groups_claim: &login.stored.groups_claim,
            now: now_secs(),
        },
    )
    .map_err(|e| e.code())
}

/// The user to sign in, created when the rules say so. `Err` is the audit reason.
async fn resolve_user(
    st: &AppState,
    login: &Login,
    id: &Identity,
) -> Result<(uuid::Uuid, Role), &'static str> {
    let existing = store::find_user_by_email(&st.pool, &id.email)
        .await
        .map_err(|e| {
            tracing::error!("oidc user lookup failed: {e}");
            "database_error"
        })?;
    let user = match decide(&login.stored.rules(), &id.email, &id.groups, existing) {
        Decision::Refuse(why) => return Err(why.code()),
        Decision::SignIn(uid) => (
            uid,
            existing.map_or(Role::Viewer, |Existing { role, .. }| role),
        ),
        Decision::Create(role) => {
            let created = store::create_user(&st.pool, &id.email, role)
                .await
                .map_err(|e| {
                    tracing::error!("oidc user create failed: {e}");
                    "database_error"
                })?;
            let uid = created.ok_or("create_conflict")?;
            audit(
                st,
                Some((uid, role)),
                actions::OIDC_USER_CREATE,
                &format!("user:{uid}"),
                Outcome::Success,
                serde_json::json!({ "role": role.as_str(), "account": id.email }),
            )
            .await;
            (uid, role)
        }
    };
    let linked = store::link_subject(&st.pool, user.0, &login.stored.issuer, &id.subject)
        .await
        .map_err(|e| {
            tracing::error!("oidc subject link failed: {e}");
            "database_error"
        })?;
    if !linked {
        return Err("subject_mismatch");
    }
    // Only after the subject is known to be this account's, so a refused sign-in changes no role.
    Ok((user.0, synced_role(st, login, id, user).await?))
}

/// The user's role after keeping it in step with the provider's groups, when that is on.
async fn synced_role(
    st: &AppState,
    login: &Login,
    id: &Identity,
    (uid, old): (uuid::Uuid, Role),
) -> Result<Role, &'static str> {
    let rules = login.stored.rules();
    // With no group rules there is nothing to stay in step with, and a group list cut at the
    // limit may be missing the group that decides.
    if !login.stored.sync_roles || rules.groups.is_empty() || id.groups.len() >= MAX_GROUPS {
        return Ok(old);
    }
    let want = resolve_role(&rules, &id.groups);
    // API tokens follow their owner's role.
    let linked_to = (login.stored.issuer.as_str(), id.subject.as_str());
    let synced = sync_role(
        &st.pool,
        uid,
        &id.email,
        linked_to,
        want,
        actions::ROLE_CHANGE,
    )
    .await
    .map_err(|e| {
        tracing::error!("oidc role update failed: {e}");
        "database_error"
    })?;
    let Some((role, previous)) = synced else {
        return Ok(old);
    };
    if let Some(previous) = previous {
        outgoing::emit_for_audit(
            st,
            actions::ROLE_CHANGE,
            &format!("user:{uid}"),
            Outcome::Success,
            serde_json::json!({ "from": previous.as_str(), "role": role.as_str(), "source": "oidc" }),
        );
    }
    Ok(role)
}

/// GET /login/oidc/callback: checks everything, then starts the session.
pub async fn callback_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let (ik, uk) = (ip_key(&cx), format!("oidc:{}", cx.ip));
    if !reserve(&st, &ik, &uk, "oidc").await {
        return login_page(
            &st,
            &cx,
            StatusCode::TOO_MANY_REQUESTS,
            Some("login.too_many"),
        )
        .await;
    }
    let (Some(code), Some(state)) = (q.get("code"), q.get("state")) else {
        let why = if q.contains_key("error") {
            "provider_error"
        } else {
            "missing_parameters"
        };
        return refuse(&st, &cx, why, None, StatusCode::UNAUTHORIZED).await;
    };
    let cookie = super::ctx::read_cookie(&headers, FLOW_COOKIE).unwrap_or("");
    let Some(flow) = Flow::open(&st.vault, cookie, state, now_secs()) else {
        return refuse(&st, &cx, "state_mismatch", None, StatusCode::UNAUTHORIZED).await;
    };
    let login = match store::load_login(&st.pool, &st.vault).await {
        Ok(Some(l)) => l,
        Ok(None) => {
            return refuse(&st, &cx, "not_configured", None, StatusCode::UNAUTHORIZED).await;
        }
        Err(e) => {
            return internal(cx.locale, format_args!("oidc settings not read: {e}"));
        }
    };
    let identity = match endpoints(&st, &login).await {
        Ok(ep) => identity_of(&st, &login, &ep, &flow, code).await,
        Err(why) => Err(why),
    };
    let identity = match identity {
        Ok(i) => i,
        Err(why) => return refuse(&st, &cx, why, None, StatusCode::UNAUTHORIZED).await,
    };
    let (uid, role) = match resolve_user(&st, &login, &identity).await {
        Ok(u) => u,
        Err(why) => {
            return refuse(
                &st,
                &cx,
                why,
                Some(&identity.email),
                StatusCode::UNAUTHORIZED,
            )
            .await;
        }
    };
    let session =
        match start_session_checked(&st, uid, Stage::Full, cx.session.as_ref(), Some(&cx)).await {
            Ok(Some(s)) => s,
            // Disabled between the lookup above and the insert.
            Ok(None) => {
                return refuse(
                    &st,
                    &cx,
                    "user_disabled",
                    Some(&identity.email),
                    StatusCode::UNAUTHORIZED,
                )
                .await;
            }
            Err(()) => return internal(cx.locale, "session not started after company sign-in"),
        };
    refund(&st, &ik, &uk);
    audit(
        &st,
        Some((uid, role)),
        actions::LOGIN_SUCCESS,
        "login",
        Outcome::Success,
        serde_json::json!({ "method": "oidc", "ip": cx.ip }),
    )
    .await;
    signed_in(&st, &cx, session)
}

/// A small page that moves on by itself. The session cookie is SameSite=Strict, so it is
/// not sent while the browser is still on the provider-initiated navigation; the page's own
/// refresh is a same-site navigation and carries it.
fn signed_in(st: &AppState, cx: &Ctx, session: String) -> Response {
    let l = cx.locale;
    let body = format!(
        "<p>{}</p><p><a href=\"/\">{}</a></p>",
        esc(&t(l, "login.oidc_done")),
        esc(&t(l, "recovery.continue")),
    );
    let mut r = page(l, StatusCode::OK, "login.title", "", &body);
    r.headers_mut()
        .insert(header::REFRESH, HeaderValue::from_static("0; url=/"));
    with_cookies(r, &[session, flow_cookie("", st.cfg.cookie_secure, 0)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flow_cookie_is_lax_httponly_and_scoped_to_the_login_path() {
        let c = flow_cookie("v", true, 600);
        assert!(c.contains("SameSite=Lax") && c.contains("HttpOnly") && c.contains("Secure"));
        assert!(c.contains("Path=/login/oidc;") && c.contains("Max-Age=600"));
        assert!(!flow_cookie("v", false, 0).contains("Secure"));
    }

    #[test]
    fn only_the_id_token_is_taken_from_the_token_answer() {
        assert_eq!(
            id_token_of(br#"{"access_token":"a","id_token":"H.P.S"}"#).as_deref(),
            Some("H.P.S")
        );
        assert_eq!(id_token_of(br#"{"access_token":"a"}"#), None);
        assert_eq!(id_token_of(b"nope"), None);
    }
}
