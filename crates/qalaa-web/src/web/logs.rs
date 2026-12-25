//! App logs. Owner and Admin only, because logs can hold secrets the app printed. The
//! page shows the last lines of the app's current container; a script (`assets/logs.js`)
//! can follow new lines over a WebSocket. Every view and every follow is audited with
//! the app and the user, never with the log text. The text is escaped here and shown with
//! `textContent` in the script.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::token::ct_eq;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::role::Role;
use qalaa_core::store::{self, ServerRecord, Stage};
use qalaa_ssh::{LOG_TAIL_DEFAULT, LOG_TAIL_MAX, parse_tail, valid_container};
use serde::Deserialize;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::actions;
use super::common::{audit, authorize, internal, nav, need_full, not_found, who};
use super::ctx::Ctx;
use super::deploy::refused;
use super::html::{alert, esc, page};
use super::monitoring::utc_text;
use super::servers::docker_of;
use super::state::AppState;

const LOGS_JS: &str = include_str!("../../assets/logs.js");

/// This page runs one script from its own origin and talks to its own origin.
const LOGS_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; \
    connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Follows running at once, over all users.
const MAX_FOLLOWS: usize = 8;
static FOLLOW_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_FOLLOWS);
/// A follow ends after this long in any case, and after this long without a new line.
const FOLLOW_TOTAL: Duration = Duration::from_secs(30 * 60);
const FOLLOW_IDLE: Duration = Duration::from_secs(10 * 60);
const RECHECK_EVERY: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_secs(5);
/// Chunks waiting between the SSH reader and the browser. Past this the reader waits.
const BUFFER_CHUNKS: usize = 32;

/// The "Logs" link on the app page, for the roles that may open it.
pub(super) fn link(l: Locale, app_id: Uuid, role: Role) -> String {
    if policy::allowed(role, Action::ViewLogs) {
        format!(
            " | <a href=\"/apps/{app_id}/logs\">{}</a>",
            esc(&t(l, "logs.link"))
        )
    } else {
        String::new()
    }
}

fn with_csp(mut r: Response) -> Response {
    r.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(LOGS_CSP),
    );
    r
}

pub async fn script_get() -> Response {
    let mut r = LOGS_JS.into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    r
}

#[derive(Deserialize, Default)]
pub struct TailQuery {
    #[serde(default)]
    tail: Option<String>,
}

fn controls(l: Locale, app_id: Uuid, tail: &str) -> String {
    format!(
        "<form method=\"get\" action=\"/apps/{app_id}/logs\"><label>{} \
         <input type=\"number\" name=\"tail\" min=\"1\" max=\"{LOG_TAIL_MAX}\" value=\"{}\"></label> \
         <button type=\"submit\">{}</button></form>",
        esc(&t(l, "logs.tail")),
        esc(tail),
        esc(&t(l, "logs.show")),
    )
}

pub async fn logs_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Query(q): Query<TailQuery>,
) -> Response {
    let resource = format!("app:{id}");
    // The demo shows canned text to its viewer, who may not read real logs.
    let a = match if st.cfg.demo {
        need_full(&cx)
    } else {
        authorize(&st, &cx, Action::ViewLogs, &resource).await
    } {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    if !a.info.scope.allows(id) {
        return not_found(l);
    }
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found(l),
        Err(e) => {
            tracing::error!("logs: get app failed: {e}");
            return internal(l);
        }
    };
    let head = format!(
        "<h2>{}: {}</h2><p><a href=\"/apps/{id}\">{}</a></p><p class=\"banner\" role=\"status\">{}</p>",
        esc(&t(l, "logs.title")),
        esc(&app.name),
        esc(&app.name),
        esc(&t(l, "logs.banner")),
    );
    let shown = |status: StatusCode, tail: &str, inner: &str| {
        let body = format!("{head}{}{inner}", controls(l, id, tail));
        with_csp(page(l, status, "logs.title", &nav(&cx), &body))
    };
    let default_tail = LOG_TAIL_DEFAULT.to_string();
    let Some(tail) = parse_tail(q.tail.as_deref()) else {
        return shown(
            StatusCode::BAD_REQUEST,
            &default_tail,
            &alert(l, "logs.invalid_tail"),
        );
    };
    let tail_text = tail.to_string();
    let Some(container) = app.current_container.clone().filter(|c| valid_container(c)) else {
        return shown(
            StatusCode::OK,
            &tail_text,
            &format!("<p>{}</p>", esc(&t(l, "logs.no_container"))),
        );
    };
    let logs = if st.cfg.demo {
        // No SSH and no audit row: the demo reads and writes nothing outside its own database.
        let now = qalaa_core::demo::tasks::unix_now();
        qalaa_ssh::LogText {
            text: qalaa_core::demo::canned::app_log(&app.name, tail, now),
            truncated: false,
        }
    } else {
        let server = match store::get_server(&st.pool, app.server_id).await {
            Ok(Some(s)) => s,
            Ok(None) => return not_found(l),
            Err(e) => {
                tracing::error!("logs: server lookup failed: {e}");
                return internal(l);
            }
        };
        audit(
            &st,
            who(a),
            actions::LOGS_VIEW,
            &resource,
            Outcome::Success,
            serde_json::json!({ "server": server.name, "container": container, "tail": tail }),
        )
        .await;
        match docker_of(&server).container_logs(&container, tail).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("logs of {container} on {} not read: {e}", server.name);
                return shown(StatusCode::BAD_GATEWAY, &tail_text, &alert(l, "logs.error"));
            }
        }
    };
    let note = if logs.truncated {
        format!("<p>{}</p>", esc(&t(l, "logs.truncated")))
    } else if logs.text.trim().is_empty() {
        format!("<p>{}</p>", esc(&t(l, "logs.empty")))
    } else {
        String::new()
    };
    // The demo shows canned logs to a viewer, who may not download real ones.
    let download_link = if policy::allowed(a.info.role, Action::ViewLogs) && !st.cfg.demo {
        format!(
            "<p><a href=\"/apps/{id}/logs/download?tail={tail_text}\">{}</a></p>",
            esc(&t(l, "logs.download"))
        )
    } else {
        String::new()
    };
    let inner = format!(
        "{note}{download_link}\
         <p><button type=\"button\" id=\"logs-follow\" hidden data-follow=\"{follow}\" data-stop=\"{stop}\">{follow}</button> \
         <button type=\"button\" id=\"logs-new\" class=\"quiet\" hidden>{new_lines}</button></p>\
         <pre id=\"logs\" class=\"mono\" dir=\"ltr\" tabindex=\"0\" aria-label=\"{label}\" \
         data-ws=\"/apps/{id}/logs/ws\" data-csrf=\"{csrf}\" data-closed=\"{closed}\">{text}</pre>\
         <script src=\"/apps/logs.js\"></script>",
        follow = esc(&t(l, "logs.follow")),
        new_lines = esc(&t(l, "logs.new_lines")),
        stop = esc(&t(l, "logs.stop")),
        label = esc(&t(l, "logs.label")),
        csrf = esc(&cx.csrf),
        closed = esc(&t(l, "logs.closed")),
        text = esc(&logs.text),
    );
    shown(StatusCode::OK, &tail_text, &inner)
}

// ---- download --------------------------------------------------------------

/// File name for a download: the app name cut to safe characters, then the UTC time.
fn download_name(app: &str, secs: i64) -> String {
    let safe: String = app
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(40)
        .collect();
    let stamp = utc_text(secs).replace(' ', "-").replace(':', "");
    format!("qalaa-{safe}-{stamp}.log")
}

/// The log text as a plain text attachment. It is never rendered or sniffed by the browser.
fn attachment(text: String, filename: &str) -> Response {
    let mut r = (StatusCode::OK, text).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

pub async fn download_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Query(q): Query<TailQuery>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ViewLogs, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    if !a.info.scope.allows(id) {
        return not_found(l);
    }
    let Some(tail) = parse_tail(q.tail.as_deref()) else {
        return refused(&cx, StatusCode::BAD_REQUEST, "logs.invalid_tail");
    };
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found(l),
        Err(e) => {
            tracing::error!("logs download: get app failed: {e}");
            return internal(l);
        }
    };
    let Some(container) = app.current_container.clone().filter(|c| valid_container(c)) else {
        return refused(&cx, StatusCode::NOT_FOUND, "logs.no_container");
    };
    let server = match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(l),
        Err(e) => {
            tracing::error!("logs download: server lookup failed: {e}");
            return internal(l);
        }
    };
    // The outcome is recorded once the read is known, and never holds log text.
    let detail = serde_json::json!({ "server": server.name, "container": container, "tail": tail });
    let read = docker_of(&server).container_logs(&container, tail).await;
    let outcome = if read.is_ok() {
        Outcome::Success
    } else {
        Outcome::Failure
    };
    audit(
        &st,
        who(a),
        actions::LOGS_DOWNLOAD,
        &resource,
        outcome,
        detail,
    )
    .await;
    match read {
        Ok(v) => attachment(v.text, &download_name(&app.name, unix_secs())),
        Err(e) => {
            tracing::warn!("log download of {container} on {} failed: {e}", server.name);
            refused(&cx, StatusCode::BAD_GATEWAY, "logs.error")
        }
    }
}

// ---- live follow -----------------------------------------------------------

struct Follow {
    csrf: String,
    app: AppRecord,
    container: String,
    server: ServerRecord,
    user: Uuid,
    role: Role,
    id_hash: [u8; 32],
    ip: String,
    permit: tokio::sync::SemaphorePermit<'static>,
}

fn plain(status: StatusCode, msg: &'static str) -> Response {
    (status, msg).into_response()
}

pub async fn ws_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let resource = format!("app:{id}");
    // A refusal is audited by `authorize`.
    let a = match authorize(&st, &cx, Action::ViewLogs, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // A WebSocket handshake is a GET, so the form middleware did not check it. The origin is
    // checked here; the token must be the first message (see `first_message_ok`), never
    // part of the URL, where proxy access logs would keep it.
    if !super::terminal::ws_origin_ok(&headers) {
        audit(
            &st,
            who(a),
            actions::AUTHZ_DENIED,
            &resource,
            Outcome::Denied,
            serde_json::json!({ "needed": "origin" }),
        )
        .await;
        return plain(StatusCode::FORBIDDEN, "forbidden");
    }
    if !a.info.scope.allows(id) {
        return plain(StatusCode::NOT_FOUND, "not found");
    }
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return plain(StatusCode::NOT_FOUND, "not found"),
        Err(e) => {
            tracing::error!("logs: get app failed: {e}");
            return plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let Some(container) = app.current_container.clone().filter(|c| valid_container(c)) else {
        return plain(StatusCode::NOT_FOUND, "not found");
    };
    let server = match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return plain(StatusCode::NOT_FOUND, "not found"),
        Err(e) => {
            tracing::error!("logs: server lookup failed: {e}");
            return plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let Ok(permit) = FOLLOW_SLOTS.try_acquire() else {
        return plain(StatusCode::TOO_MANY_REQUESTS, "too many live log views");
    };
    let Ok(ws) = ws else {
        return plain(StatusCode::BAD_REQUEST, "not a WebSocket request");
    };
    let follow = Follow {
        csrf: cx.csrf.clone(),
        app,
        container,
        server,
        user: a.info.user_id,
        role: a.info.role,
        id_hash: a.id_hash,
        ip: cx.ip.clone(),
        permit,
    };
    ws.max_message_size(1024)
        .on_upgrade(move |socket| run_follow(st, socket, follow))
}

/// Whether the browser session behind a follow may still read logs. A failed check
/// counts as no.
async fn still_allowed(st: &AppState, id_hash: &[u8; 32], app: Uuid) -> bool {
    matches!(
        store::touch_session(
            &st.pool,
            id_hash,
            st.cfg.idle_timeout.as_secs_f64(),
            st.cfg.absolute_timeout.as_secs_f64(),
        )
        .await,
        Ok(Some(i)) if i.stage == Stage::Full
            && policy::allowed(i.role, Action::ViewLogs)
            && i.scope.allows(app)
    )
}

fn close_frame(code: u16, reason: &str) -> Message {
    Message::Close(Some(CloseFrame {
        code,
        reason: reason.to_owned().into(),
    }))
}

/// How long a new socket has to send its token.
pub(super) const FIRST_MESSAGE_WAIT: Duration = Duration::from_secs(5);

/// The first message must be a text message equal to the session token.
pub(super) fn first_message_ok(msg: Option<&Message>, csrf: &str) -> bool {
    matches!(msg, Some(Message::Text(t)) if !csrf.is_empty() && ct_eq(t.as_str(), csrf))
}

async fn run_follow(st: AppState, mut socket: WebSocket, f: Follow) {
    let _slot = f.permit;
    let first = match tokio::time::timeout(FIRST_MESSAGE_WAIT, socket.recv()).await {
        Ok(Some(Ok(m))) => Some(m),
        _ => None,
    };
    if !first_message_ok(first.as_ref(), &f.csrf) {
        audit(
            &st,
            Some((f.user, f.role)),
            actions::AUTHZ_DENIED,
            &format!("app:{}", f.app.id),
            Outcome::Denied,
            serde_json::json!({ "needed": "token" }),
        )
        .await;
        let _ = socket.send(close_frame(1008, "forbidden")).await;
        return;
    }
    audit(
        &st,
        Some((f.user, f.role)),
        actions::LOGS_FOLLOW,
        &format!("app:{}", f.app.id),
        Outcome::Success,
        serde_json::json!({
            "server": f.server.name,
            "container": f.container,
            "ip": f.ip,
        }),
    )
    .await;

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(BUFFER_CHUNKS);
    let docker = docker_of(&f.server);
    let container = f.container.clone();
    let mut ssh =
        tokio::spawn(async move { docker.follow_logs(&container, tx, FOLLOW_TOTAL).await });

    let started = Instant::now();
    let mut last_output = Instant::now();
    let mut last_recheck = Instant::now();
    let mut tick = tokio::time::interval(TICK);
    let mut why = loop {
        tokio::select! {
            msg = socket.recv() => match msg {
                Some(Ok(Message::Close(_)) | Err(_)) | None => break "client_closed",
                Some(Ok(_)) => {}
            },
            out = rx.recv() => match out {
                Some(bytes) => {
                    last_output = Instant::now();
                    if socket.send(Message::Binary(bytes.into())).await.is_err() {
                        break "client_closed";
                    }
                }
                None => break "ended",
            },
            _ = tick.tick() => {
                if last_output.elapsed() >= FOLLOW_IDLE {
                    break "idle_timeout";
                }
                if started.elapsed() >= FOLLOW_TOTAL {
                    break "max_duration";
                }
                if last_recheck.elapsed() >= RECHECK_EVERY {
                    last_recheck = Instant::now();
                    if !still_allowed(&st, &f.id_hash, f.app.id).await {
                        break "session_ended";
                    }
                }
            }
        }
    };

    // Dropping the receiver makes the SSH side close its connection.
    drop(rx);
    let ended = tokio::time::timeout(Duration::from_secs(5), &mut ssh).await;
    match ended {
        Ok(Ok(Err(e))) => {
            tracing::warn!(
                "log follow of {} on {} failed: {e}",
                f.container,
                f.server.name
            );
            why = "ssh_failed";
        }
        Ok(_) => {}
        Err(_) => ssh.abort(),
    }
    let _ = socket.send(close_frame(1000, why)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_owner_and_admin_get_the_link() {
        let id = Uuid::nil();
        assert!(link(Locale::En, id, Role::Owner).contains("/logs"));
        assert!(link(Locale::En, id, Role::Admin).contains("/logs"));
        assert!(link(Locale::En, id, Role::Viewer).is_empty());
    }

    #[test]
    fn the_download_name_holds_only_safe_characters_and_the_time() {
        assert_eq!(
            download_name("web-app_1", 1_796_825_040),
            "qalaa-web-app_1-2026-12-09-1404-UTC.log"
        );
        let n = download_name("a/../b\"c;d e\r\n", 0);
        assert!(!n.contains(['/', '"', ';', ' ', '\r', '\n', '\\']), "{n}");
        assert!(n.ends_with(".log") && n.starts_with("qalaa-"));
    }

    #[tokio::test]
    async fn the_download_is_an_unsniffed_uncached_plain_text_attachment() {
        let r = attachment("line one\n<b>x</b>\n".to_owned(), "qalaa-web-1.log");
        assert_eq!(r.status(), StatusCode::OK);
        let h = r.headers();
        assert_eq!(h[header::CONTENT_TYPE], "text/plain; charset=utf-8");
        assert_eq!(
            h[header::CONTENT_DISPOSITION],
            "attachment; filename=\"qalaa-web-1.log\""
        );
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        assert_eq!(&body[..], b"line one\n<b>x</b>\n");
    }

    #[test]
    fn the_download_uses_the_same_tail_cap_as_the_page() {
        assert_eq!(parse_tail(Some("2000")), Some(LOG_TAIL_MAX));
        assert_eq!(parse_tail(Some("2001")), None);
        assert_eq!(parse_tail(None), Some(LOG_TAIL_DEFAULT));
    }

    #[test]
    fn the_first_message_must_be_the_exact_text_token() {
        let text = |s: &str| Message::Text(s.to_owned().into());
        assert!(first_message_ok(Some(&text("tok")), "tok"));
        assert!(!first_message_ok(Some(&text("nope")), "tok"));
        assert!(!first_message_ok(Some(&text("")), ""));
        assert!(!first_message_ok(
            Some(&Message::Binary(b"tok".to_vec().into())),
            "tok"
        ));
        assert!(!first_message_ok(None, "tok"));
    }

    #[test]
    fn the_page_policy_allows_its_own_script_and_socket_only() {
        assert!(LOGS_CSP.contains("script-src 'self'") && LOGS_CSP.contains("connect-src 'self'"));
        assert!(!LOGS_CSP.contains("unsafe-eval") && !LOGS_CSP.contains("script-src 'unsafe"));
    }
}
