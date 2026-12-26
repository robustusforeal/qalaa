//! Helpers shared by the handlers: audit, session gates, navigation, cookies.

use crate::html;
use crate::web::markup::Markup;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use qalaa_core::audit::{self, AuditEvent, Outcome};
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::token::{hash_token, new_token};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::role::Role;
use qalaa_core::store::{self, Stage};
use uuid::Uuid;

use crate::web::actions;
use crate::web::ctx::{Authed, Ctx, cookie, expired_cookie, session_cookie_name};
use crate::web::html::{esc, page, redirect};
use crate::web::state::AppState;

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
        detail: detail.clone(),
    };
    if let Err(e) = audit::append(&st.pool, &ev).await {
        tracing::error!("audit write failed for {action}: {e}");
    }
    // Outgoing webhooks listen to a few of these rows. Queued, never awaited.
    crate::web::monitoring::outgoing::emit_for_audit(st, action, resource, outcome, detail);
}

pub fn who(a: &Authed) -> Option<(Uuid, Role)> {
    Some((a.info.user_id, a.info.role))
}

/// The page that holds the form a post to `path` came from. Every answer is a page that a GET
/// can reach.
pub fn parent_page(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let keep = match parts.as_slice() {
        ["servers", "new" | "key" | "confirm", ..] => return "/servers/new".to_owned(),
        ["servers", _, "remove" | "builder"] | ["logout"] | ["demo", ..] => return "/".to_owned(),
        ["monitoring", "mutes", ..] => 1,
        ["backups", "files", _, "restore"] => 4,
        ["servers", _, _, ..] | ["users", _, "apps"] => 3,
        [
            "apps" | "stacks" | "settings" | "monitoring" | "integrations" | "invite" | "2fa",
            _,
            ..,
        ]
        | ["backups", "audit" | "storage", ..]
        | ["databases", "new"]
        | ["logs", "search"] => 2,
        _ => 1,
    };
    format!("/{}", parts[..keep.min(parts.len())].join("/"))
}

tokio::task_local! {
    /// The short id of the request being served. Its log lines carry it, and the internal
    /// error page shows it.
    pub static REFERENCE: String;
}

/// Eight random characters, enough to find one request in a log.
pub fn new_reference() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_owned()
}

/// An error page: one sentence, more HTML after it, and the way home.
fn dead_end(locale: Locale, status: StatusCode, key: &str, more: &Markup) -> Response {
    page(
        locale,
        status,
        "error.title",
        &Markup::default(),
        &html!(
            "<p>{}</p>{more}<p><a href=\"/\">{}</a></p>",
            esc(&t(locale, key)),
            esc(&t(locale, "error.home")),
            more = more
        ),
    )
}

/// The internal error page. The caller names the cause, so none is dropped silently: it is
/// logged here, once, under the reference the page shows.
pub fn internal(locale: Locale, cause: impl std::fmt::Display) -> Response {
    let reference = REFERENCE
        .try_with(Clone::clone)
        .unwrap_or_else(|_| new_reference());
    let cause = cause.to_string();
    tracing::error!(
        reference,
        "internal error page: {}",
        qalaa_core::logging::redact(&cause)
    );
    let more = html!(
        "<p>{}: <code dir=\"ltr\">{}</code></p>",
        esc(&t(locale, "error.reference")),
        esc(&reference)
    );
    dead_end(
        locale,
        StatusCode::INTERNAL_SERVER_ERROR,
        "error.internal",
        &more,
    )
}

pub fn not_found(locale: Locale) -> Response {
    dead_end(
        locale,
        StatusCode::NOT_FOUND,
        "error.not_found",
        &Markup::default(),
    )
}

pub fn forbidden(locale: Locale) -> Response {
    dead_end(
        locale,
        StatusCode::FORBIDDEN,
        "error.forbidden",
        &Markup::default(),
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
    start_session_checked(st, user, stage, previous, None)
        .await?
        .ok_or(())
}

/// Like `start_session`, but `Ok(None)` says the user is disabled (no session was stored), so
/// a caller can answer with a refusal instead of a server error.
pub async fn start_session_checked(
    st: &AppState,
    user: Uuid,
    stage: Stage,
    previous: Option<&Authed>,
    client: Option<&Ctx>,
) -> Result<Option<String>, ()> {
    let id = new_token().map_err(|_| ())?;
    let csrf = new_token().map_err(|_| ())?;
    revoke_previous(st, previous).await?;
    match store::create_session(&st.pool, &hash_token(&id), user, stage, &csrf).await {
        Ok(true) => {
            if let Some(cx) = client {
                record_client(st, &id, cx).await;
            }
            Ok(Some(session_cookie(st, &id)))
        }
        Ok(false) => {
            tracing::warn!("session refused: the user is disabled");
            Ok(None)
        }
        Err(e) => {
            tracing::error!("create session failed: {e}");
            Err(())
        }
    }
}

/// `start_session` for the pending session after a password check. It fails when the password
/// was changed or reset meanwhile.
pub async fn start_password_session(
    st: &AppState,
    user: Uuid,
    cx: &Ctx,
    verified_hash: &str,
) -> Result<String, ()> {
    let id = new_token().map_err(|_| ())?;
    let csrf = new_token().map_err(|_| ())?;
    revoke_previous(st, cx.session.as_ref()).await?;
    let hash = hash_token(&id);
    match store::create_password_session(&st.pool, &hash, user, &csrf, verified_hash).await {
        Ok(true) => Ok(session_cookie(st, &id)),
        Ok(false) => {
            tracing::warn!("session refused: the account changed during sign-in");
            Err(())
        }
        Err(e) => {
            tracing::error!("create session failed: {e}");
            Err(())
        }
    }
}

/// `start_session` for a full session right after a second-factor check. It fails when the
/// user's factor was reset meanwhile, so a sign-in in flight cannot outlive the reset.
pub async fn start_factor_session(st: &AppState, user: Uuid, cx: &Ctx) -> Result<String, ()> {
    let id = new_token().map_err(|_| ())?;
    let csrf = new_token().map_err(|_| ())?;
    let pending = cx.session.as_ref().ok_or(())?;
    let hash = hash_token(&id);
    match store::create_factor_session(&st.pool, &hash, user, &csrf, &pending.id_hash).await {
        Ok(true) => {
            record_client(st, &id, cx).await;
            Ok(session_cookie(st, &id))
        }
        Ok(false) => {
            tracing::warn!("session refused: sign-in was cut off by a reset");
            Err(())
        }
        Err(e) => {
            tracing::error!("create session failed: {e}");
            Err(())
        }
    }
}

/// Only for the sessions page, so a failure is logged and the sign-in goes on. The demo user
/// is not recorded: every visitor shares it and would see the others.
async fn record_client(st: &AppState, id: &str, cx: &Ctx) {
    if let Err(e) =
        store::set_session_client(&st.pool, &hash_token(id), &cx.ip, &cx.side.agent).await
    {
        tracing::error!("session client not recorded: {e}");
    }
}

async fn revoke_previous(st: &AppState, previous: Option<&Authed>) -> Result<(), ()> {
    if let Some(p) = previous {
        store::revoke_session(&st.pool, &p.id_hash)
            .await
            .map_err(|e| tracing::error!("revoke failed: {e}"))?;
    }
    Ok(())
}

/// The cookie that carries the session id `id`.
pub fn session_cookie(st: &AppState, id: &str) -> String {
    cookie(
        session_cookie_name(st.cfg.cookie_secure),
        id,
        st.cfg.cookie_secure,
        st.cfg.absolute_timeout.as_secs(),
    )
}

pub fn clear_session_cookie(st: &AppState) -> String {
    expired_cookie(
        session_cookie_name(st.cfg.cookie_secure),
        st.cfg.cookie_secure,
    )
}

/// The sidebar for a full session (logout is a POST form with the CSRF token), or just the
/// language link before sign-in.
pub fn nav(cx: &Ctx) -> Markup {
    let l = cx.locale;
    let Some(a) = cx.session.as_ref().filter(|a| a.info.stage == Stage::Full) else {
        return html!(
            "<nav>{}</nav>",
            crate::web::lang_switch::switcher(l, &cx.side.path, &cx.side.query)
        );
    };
    crate::web::sidebar::render_with(
        l,
        a.info.role,
        &cx.side.path,
        &cx.side.query,
        cx.side.setup_left,
        &cx.csrf,
    )
}

#[cfg(test)]
mod nav_tests {
    use super::*;

    #[test]
    fn the_signed_out_nav_lists_every_language_and_keeps_the_query() {
        for here in Locale::ALL {
            let cx = Ctx {
                locale: here,
                csrf: String::new(),
                ip: String::new(),
                side: crate::web::ctx::Side {
                    confirmed: false,
                    action: String::new(),
                    agent: String::new(),
                    path: "/login".to_owned(),
                    query: vec![("next".to_owned(), "/apps".to_owned())],
                    setup_left: 0,
                },
                session: None,
            };
            let h = nav(&cx);
            for o in Locale::ALL {
                assert!(h.contains(&*html!("<option value=\"{}\"", o.code())), "{h}");
            }
            assert!(h.contains("name=\"next\" value=\"/apps\""), "{h}");
            assert!(h.contains("action=\"/login\""), "{h}");
        }
    }
}

#[cfg(test)]
mod error_page_tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_failing_store_call_is_logged_under_the_reference_of_its_page() {
        let pool = sqlx::PgPool::connect_lazy("postgres://u:p@localhost/x").unwrap();
        pool.close().await;
        let error = qalaa_core::store::list_users(&pool).await.unwrap_err();

        let log = Captured::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            REFERENCE.sync_scope("abc12345".to_owned(), || {
                internal(Locale::En, format_args!("list users failed: {error}"))
            })
        });

        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("abc12345"), "{text}");
        assert!(text.contains("list users failed: "), "{text}");
    }

    #[tokio::test]
    async fn the_internal_error_page_shows_its_reference_and_the_way_home() {
        let page = REFERENCE
            .scope("abc12345".to_owned(), async {
                internal(Locale::En, "test cause")
            })
            .await;
        let body = axum::body::to_bytes(page.into_body(), 1 << 20)
            .await
            .unwrap();
        let html = String::from_utf8_lossy(&body);
        assert!(html.contains("<code dir=\"ltr\">abc12345</code>"), "{html}");
        assert!(html.contains("href=\"/\""), "{html}");
    }
}
