//! Helpers shared by the handlers: audit, session gates, navigation, cookies.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use qalaa_core::audit::{self, AuditEvent, Outcome};
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::token::{hash_token, new_token};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::role::Role;
use qalaa_core::store::{self, Stage};
use uuid::Uuid;

use super::actions;
use super::ctx::{Authed, Ctx, SESSION_COOKIE, cookie, expired_cookie};
use super::html::{esc, page, redirect};
use super::state::AppState;

/// Writes one audit row. A failure to write is logged loudly but does not turn a
/// completed action into an error page. `detail` must never hold secrets.
pub async fn audit(
    st: &AppState,
    who: Option<(Uuid, Role)>,
    action: &str,
    resource: &str,
    outcome: Outcome,
    detail: serde_json::Value,
) {
    let ev = AuditEvent {
        actor_kind: if who.is_some() { "user" } else { "system" },
        actor_id: who.map_or_else(|| "anonymous".to_owned(), |(id, _)| id.to_string()),
        actor_role: who.map(|(_, r)| r),
        action: action.to_owned(),
        resource: resource.to_owned(),
        outcome,
        detail,
    };
    if let Err(e) = audit::append(&st.pool, &ev).await {
        tracing::error!("audit write failed for {action}: {e}");
    }
}

pub fn who(a: &Authed) -> Option<(Uuid, Role)> {
    Some((a.info.user_id, a.info.role))
}

pub fn internal(locale: Locale) -> Response {
    page(
        locale,
        StatusCode::INTERNAL_SERVER_ERROR,
        "error.title",
        "",
        &format!("<p>{}</p>", esc(&t(locale, "error.internal"))),
    )
}

pub fn not_found(locale: Locale) -> Response {
    page(
        locale,
        StatusCode::NOT_FOUND,
        "error.title",
        "",
        &format!("<p>{}</p>", esc(&t(locale, "error.not_found"))),
    )
}

pub fn forbidden(locale: Locale) -> Response {
    page(
        locale,
        StatusCode::FORBIDDEN,
        "error.title",
        "",
        &format!("<p>{}</p>", esc(&t(locale, "error.forbidden"))),
    )
}

pub fn with_cookies(mut r: Response, cookies: &[String]) -> Response {
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            r.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    r
}

/// Where a half-authenticated session must go next.
pub fn pending_target(a: &Authed) -> &'static str {
    if a.info.stage == Stage::Enrol {
        "/2fa/enrol"
    } else {
        "/2fa/verify"
    }
}

/// A fully authenticated session, or the redirect to send instead.
pub fn need_full(cx: &Ctx) -> Result<&Authed, Response> {
    match &cx.session {
        None => Err(redirect("/login")),
        Some(a) if a.info.stage == Stage::Full => Ok(a),
        Some(a) => Err(redirect(pending_target(a))),
    }
}

/// A session that passed the password but not yet the second factor.
pub fn need_pending(cx: &Ctx) -> Result<&Authed, Response> {
    match &cx.session {
        None => Err(redirect("/login")),
        Some(a) if a.info.stage == Stage::PasswordOk => Ok(a),
        Some(a) if a.info.stage == Stage::Enrol => Err(redirect("/2fa/enrol")),
        Some(_) => Err(redirect("/")),
    }
}

/// A session born from the setup token or an invite, which may enrol a second factor.
pub fn need_enrol(cx: &Ctx) -> Result<&Authed, Response> {
    match &cx.session {
        None => Err(redirect("/login")),
        Some(a) if a.info.stage == Stage::Enrol => Ok(a),
        Some(a) if a.info.stage == Stage::PasswordOk => Err(redirect("/2fa/verify")),
        Some(_) => Err(redirect("/")),
    }
}

/// Full session plus permission. A refusal is audited and answered with 403.
pub async fn authorize<'a>(
    st: &AppState,
    cx: &'a Ctx,
    action: Action,
    resource: &str,
) -> Result<&'a Authed, Response> {
    let a = need_full(cx)?;
    if policy::require(a.info.role, action).is_err() {
        audit(
            st,
            who(a),
            actions::AUTHZ_DENIED,
            resource,
            Outcome::Denied,
            serde_json::json!({ "needed": format!("{action:?}") }),
        )
        .await;
        return Err(forbidden(cx.locale));
    }
    Ok(a)
}

/// Creates a fresh session (new random id and CSRF token) and returns its cookie.
/// Any previous session id is revoked first, so an id never survives a privilege change.
pub async fn start_session(
    st: &AppState,
    user: Uuid,
    stage: Stage,
    previous: Option<&Authed>,
) -> Result<String, ()> {
    let id = new_token().map_err(|_| ())?;
    let csrf = new_token().map_err(|_| ())?;
    if let Some(p) = previous {
        store::revoke_session(&st.pool, &p.id_hash)
            .await
            .map_err(|e| tracing::error!("revoke failed: {e}"))?;
    }
    store::create_session(&st.pool, &hash_token(&id), user, stage, &csrf)
        .await
        .map_err(|e| tracing::error!("create session failed: {e}"))?;
    Ok(cookie(
        SESSION_COOKIE,
        &id,
        st.cfg.cookie_secure,
        st.cfg.absolute_timeout.as_secs(),
    ))
}

pub fn clear_session_cookie(st: &AppState) -> String {
    expired_cookie(SESSION_COOKIE, st.cfg.cookie_secure)
}

/// Navigation bar for a full session. Logout is a POST form with the CSRF token.
pub fn nav(cx: &Ctx) -> String {
    let l = cx.locale;
    let Some(a) = cx.session.as_ref().filter(|a| a.info.stage == Stage::Full) else {
        return format!(
            "<nav><a href=\"?lang={}\">{}</a></nav>",
            l.other().code(),
            esc(&t(l, "nav.language"))
        );
    };
    let users = if policy::allowed(a.info.role, Action::ManageUsers) {
        format!("<a href=\"/users\">{}</a> ", esc(&t(l, "nav.users")))
    } else {
        String::new()
    };
    let users = if policy::allowed(a.info.role, Action::ManageAlerts) {
        format!(
            "{users}<a href=\"/alerts\">{}</a> ",
            esc(&t(l, "nav.alerts"))
        )
    } else {
        users
    };
    let users = if policy::allowed(a.info.role, Action::ViewLogs) {
        format!(
            "{users}<a href=\"/activity\">{}</a> ",
            esc(&t(l, "nav.activity"))
        )
    } else {
        users
    };
    let users = if policy::allowed(a.info.role, Action::ManageAppearance) {
        format!(
            "{users}<a href=\"/settings/appearance\">{}</a> ",
            esc(&t(l, "nav.appearance"))
        )
    } else {
        users
    };
    let users = if policy::allowed(a.info.role, Action::ManageTokens) {
        format!(
            "{users}<a href=\"/settings/tokens\">{}</a> ",
            esc(&t(l, "nav.tokens"))
        )
    } else {
        users
    };
    let users = format!(
        "{users}<a href=\"/settings/sessions\">{}</a> ",
        esc(&t(l, "nav.sessions"))
    );
    let users = if policy::allowed(a.info.role, Action::OpenTerminal) {
        format!(
            "{users}<a href=\"/terminal\">{}</a> ",
            esc(&t(l, "nav.terminal"))
        )
    } else {
        users
    };
    format!(
        "<nav><a href=\"/home\">{home}</a> <a href=\"/\">{servers}</a> <a href=\"/apps\">{apps}</a> <a href=\"/registries\">{registries}</a> <a href=\"/backups\">{backups}</a> <a href=\"/monitoring\">{monitoring}</a> {users}<a href=\"?lang={other}\">{lang}</a> \
         <form method=\"post\" action=\"/logout\" style=\"display:inline\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><button type=\"submit\">{out}</button></form></nav>",
        home = esc(&t(l, "nav.home")),
        servers = esc(&t(l, "nav.servers")),
        apps = esc(&t(l, "nav.apps")),
        registries = esc(&t(l, "nav.registries")),
        backups = esc(&t(l, "nav.backups")),
        monitoring = esc(&t(l, "nav.monitoring")),
        other = l.other().code(),
        lang = esc(&t(l, "nav.language")),
        csrf = esc(&cx.csrf),
        out = esc(&t(l, "nav.logout")),
    )
}
