//! The container terminal. Owner only, on every page and on the WebSocket upgrade, and
//! only within five minutes of the Owner proving who they are again. Every session is
//! recorded (asciinema v2, sealed with the panel key) and audited at start and end.
//!
//! The browser side is `assets/term.js`: a few dozen lines that show output in a `<pre>`
//! and send keys. A full xterm.js is about 300 KB of vendored minified code that nobody
//! here can review, so it was not chosen. The cost is that programs that redraw the whole
//! screen do not display properly. Shells, log tails and one-off commands do.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Form;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::password;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::Locale;
use qalaa_core::i18n::t;
use qalaa_core::store::{self, ServerRecord, Stage};
use qalaa_core::terminal::{self, Deny, NewSession, Progress, Recorder, Stream};
use qalaa_ssh::{TtyIn, valid_container};
use serde::Deserialize;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::actions;
use super::auth::{check_second_factor, ip_key, refund, reserve};
use super::common::{audit, authorize, forbidden, internal, nav, not_found, who};
use super::ctx::{Authed, Ctx, origin_ok};
use super::html::{alert, esc, field, form, hidden, page, redirect, submit, time};
use super::monitoring::utc_text;
use super::servers::docker_of;
use super::state::AppState;

const TERM_JS: &str = include_str!("../../assets/term.js");

/// The terminal pages run one script, from this same origin, and talk to this same origin.
const TERMINAL_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; \
    connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

const LIST_LIMIT: Duration = Duration::from_secs(20);
const CHECKPOINT_EVERY: Duration = Duration::from_secs(10);
const SESSION_RECHECK_EVERY: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_secs(5);
const DEFAULT_SIZE: (u32, u32) = (100, 30);

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

fn with_terminal_csp(mut r: Response) -> Response {
    r.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(TERMINAL_CSP),
    );
    r
}

// ---- guards ----------------------------------------------------------------

/// A relative path inside the terminal area, or `/terminal`. Anything else (another
/// host, a scheme, `//`, backslashes, odd characters) is dropped, so the form cannot
/// be used to bounce the Owner to another site.
pub fn safe_next(next: &str) -> &str {
    let ok = (next.starts_with("/terminal")
        || next.starts_with("/backups/files/")
        || (next.starts_with("/servers/") && next.ends_with("/recover"))
        || next == "/users"
        || next == "/settings/tokens"
        || next == "/servers/key")
        && next.len() <= 300
        && !next.contains("//")
        && !next.contains("..")
        && next
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/_.-".contains(c));
    if ok { next } else { "/terminal" }
}

/// A WebSocket handshake from a browser always carries `Origin`. Unlike a form post,
/// a missing one is refused here.
pub fn ws_origin_ok(headers: &HeaderMap) -> bool {
    headers.contains_key(header::ORIGIN) && origin_ok(headers)
}

pub(super) fn reauth_page(
    cx: &Ctx,
    next: &str,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let l = cx.locale;
    let mut inner = format!("<p>{}</p>", esc(&t(l, "terminal.reauth.intro")));
    if let Some(k) = error {
        inner.push_str(&alert(l, k));
    }
    inner.push_str(&field(
        l,
        "terminal.reauth.code",
        "code",
        "text",
        "",
        "autocomplete=\"one-time-code\" inputmode=\"numeric\"",
    ));
    inner.push_str(&format!("<p>{}</p>", esc(&t(l, "terminal.reauth.or"))));
    inner.push_str(&field(
        l,
        "login.password",
        "password",
        "password",
        "",
        "autocomplete=\"current-password\"",
    ));
    inner.push_str(&hidden("next", safe_next(next)));
    inner.push_str(&submit(l, "terminal.reauth.submit"));
    page(
        l,
        status,
        "terminal.reauth.title",
        &nav(cx),
        &form("/terminal/reauth", &cx.csrf, &inner),
    )
}

/// Owner, signed in fully, re-authenticated in the last five minutes. Otherwise the
/// answer to send instead: 403 for a non-owner, the re-authentication form for a stale one.
async fn gate<'a>(st: &AppState, cx: &'a Ctx, next: &str) -> Result<&'a Authed, Response> {
    let a = authorize(st, cx, Action::OpenTerminal, "terminal").await?;
    match store::reauth_age_secs(&st.pool, &a.id_hash).await {
        Ok(age) => match terminal::guard(a.info.role, age) {
            Ok(()) => Ok(a),
            Err(Deny::NotOwner) => Err(forbidden(cx.locale)),
            Err(Deny::NeedReauth) => Err(reauth_page(cx, next, None, StatusCode::OK)),
        },
        Err(e) => {
            tracing::error!("re-authentication age not read: {e}");
            Err(internal(cx.locale))
        }
    }
}

/// For an Owner-only step outside the terminal: the re-authentication page (which comes back
/// to `next`), unless this session proved who it is in the last five minutes.
pub(super) async fn not_just_confirmed(
    st: &AppState,
    cx: &Ctx,
    a: &Authed,
    next: &str,
) -> Option<Response> {
    match store::reauth_age_secs(&st.pool, &a.id_hash).await {
        Ok(age) => match terminal::guard(a.info.role, age) {
            Ok(()) => None,
            Err(Deny::NotOwner) => Some(forbidden(cx.locale)),
            Err(Deny::NeedReauth) => Some(reauth_page(cx, next, None, StatusCode::OK)),
        },
        Err(e) => {
            tracing::error!("re-authentication age not read: {e}");
            Some(internal(cx.locale))
        }
    }
}

// ---- re-authentication -----------------------------------------------------

#[derive(Deserialize)]
pub struct ReauthForm {
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    next: String,
}

async fn password_ok(st: &AppState, user: Uuid, given: &str) -> Result<bool, ()> {
    let u = store::find_user(&st.pool, user)
        .await
        .map_err(|e| tracing::error!("re-authentication lookup failed: {e}"))?
        .ok_or(())?;
    Ok(password::verify(given, &u.password_hash))
}

pub async fn reauth_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<ReauthForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::OpenTerminal, "terminal").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let next = safe_next(&f.next).to_owned();
    let ik = ip_key(&cx);
    let uk = format!("reauth:{}", a.info.user_id);
    if !reserve(&st, &ik, &uk, &a.info.username).await {
        return reauth_page(
            &cx,
            &next,
            Some("login.too_many"),
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    // A code is checked if one was typed, the password otherwise.
    let verified = if f.code.trim().is_empty() {
        password_ok(&st, a.info.user_id, &f.password).await
    } else {
        check_second_factor(&st, a.info.user_id, &f.code).await
    };
    match verified {
        Ok(true) => {
            refund(&st, &ik, &uk);
            match store::mark_reauth(&st.pool, &a.id_hash).await {
                Ok(true) => {}
                Ok(false) => return redirect("/login"),
                Err(e) => {
                    tracing::error!("re-authentication not recorded: {e}");
                    return internal(cx.locale);
                }
            }
            audit(
                &st,
                who(a),
                actions::TERMINAL_REAUTH,
                "terminal",
                Outcome::Success,
                serde_json::json!({ "method": if f.code.trim().is_empty() { "password" } else { "code" } }),
            )
            .await;
            redirect(&next)
        }
        Ok(false) => {
            audit(
                &st,
                who(a),
                actions::TERMINAL_REAUTH,
                "terminal",
                Outcome::Failure,
                serde_json::json!({}),
            )
            .await;
            reauth_page(&cx, &next, Some("login.error"), StatusCode::UNAUTHORIZED)
        }
        Err(()) => {
            refund(&st, &ik, &uk);
            internal(cx.locale)
        }
    }
}

// ---- pages -----------------------------------------------------------------

pub async fn script_get() -> Response {
    let mut r = TERM_JS.into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    r
}

async fn server_of(st: &AppState, id: Uuid) -> Result<Option<ServerRecord>, ()> {
    store::get_server(&st.pool, id)
        .await
        .map_err(|e| tracing::error!("terminal server lookup failed: {e}"))
}

pub async fn servers_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = gate(&st, &cx, "/terminal").await {
        return r;
    }
    let l = cx.locale;
    let servers = match store::list_server_records(&st.pool).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("terminal server list failed: {e}");
            return internal(l);
        }
    };
    let mut body = format!(
        "<p class=\"banner\" role=\"status\">{}</p><p><a href=\"/terminal-sessions\">{}</a></p><ul>",
        esc(&t(l, "terminal.banner")),
        esc(&t(l, "terminal.sessions")),
    );
    for s in &servers {
        body.push_str(&format!(
            "<li><a href=\"/terminal/{}\">{}</a></li>",
            s.id,
            esc(&s.name)
        ));
    }
    body.push_str("</ul>");
    page(l, StatusCode::OK, "terminal.title", &nav(&cx), &body)
}

pub async fn containers_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(sid): Path<Uuid>,
) -> Response {
    if let Err(r) = gate(&st, &cx, &format!("/terminal/{sid}")).await {
        return r;
    }
    let l = cx.locale;
    let server = match server_of(&st, sid).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(l),
        Err(()) => return internal(l),
    };
    let names = tokio::time::timeout(LIST_LIMIT, docker_of(&server).running_containers()).await;
    let body = match names {
        Ok(Ok(names)) if names.is_empty() => {
            format!("<p>{}</p>", esc(&t(l, "terminal.no_containers")))
        }
        Ok(Ok(names)) => {
            let items: String = names
                .iter()
                .map(|n| {
                    format!(
                        "<li><a href=\"/terminal/{sid}/{n}\"><code>{}</code></a></li>",
                        esc(n)
                    )
                })
                .collect();
            format!(
                "<p class=\"banner\" role=\"status\">{}</p><ul>{items}</ul>",
                esc(&t(l, "terminal.banner"))
            )
        }
        Ok(Err(e)) => {
            tracing::warn!("terminal: containers of {} not listed: {e}", server.name);
            alert(l, "terminal.error.list")
        }
        Err(_) => alert(l, "terminal.error.list"),
    };
    page(l, StatusCode::OK, "terminal.title", &nav(&cx), &body)
}

pub async fn terminal_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((sid, name)): Path<(Uuid, String)>,
) -> Response {
    // The name is checked before anything else is done with it, also for the redirect target.
    if !valid_container(&name) {
        return not_found(cx.locale);
    }
    if let Err(r) = gate(&st, &cx, &format!("/terminal/{sid}/{name}")).await {
        return r;
    }
    let l = cx.locale;
    match server_of(&st, sid).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(l),
        Err(()) => return internal(l),
    }
    let body = format!(
        "<p class=\"banner\" role=\"status\">{banner}</p>\
         <pre id=\"term\" tabindex=\"0\" aria-label=\"{label}\" aria-describedby=\"term-help\" data-ws=\"/terminal/{sid}/{name}/ws\" \
         data-csrf=\"{csrf}\" data-closed=\"{closed}\"></pre>\
         <p id=\"term-help\" class=\"muted\" tabindex=\"-1\">{help}</p>\
         <form id=\"term-line\" hidden><label>{command} <input id=\"term-input\" dir=\"ltr\" \
         autocomplete=\"off\" autocapitalize=\"off\" autocorrect=\"off\" spellcheck=\"false\" \
         enterkeyhint=\"send\"></label> <button type=\"submit\">{send}</button></form>\
         <noscript><p>{noscript}</p></noscript><script src=\"/terminal/term.js\"></script>",
        banner = esc(&t(l, "terminal.banner")),
        label = esc(&t(l, "terminal.label")),
        help = esc(&t(l, "terminal.keys_help")),
        command = esc(&t(l, "terminal.command")),
        send = esc(&t(l, "terminal.send")),
        noscript = esc(&t(l, "terminal.noscript")),
        name = esc(&name),
        csrf = esc(&cx.csrf),
        closed = esc(&t(l, "terminal.closed")),
    );
    with_terminal_csp(page(l, StatusCode::OK, "terminal.title", &nav(&cx), &body))
}

// ---- the session -----------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct WsQuery {
    cols: Option<u32>,
    rows: Option<u32>,
}

struct Params {
    csrf: String,
    id: Uuid,
    user: Uuid,
    username: String,
    id_hash: [u8; 32],
    server: ServerRecord,
    container: String,
    ip: String,
    size: (u32, u32),
    permit: tokio::sync::OwnedSemaphorePermit,
}

fn plain(status: StatusCode, msg: &'static str) -> Response {
    (status, msg).into_response()
}

pub async fn ws_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((sid, name)): Path<(Uuid, String)>,
    Query(q): Query<WsQuery>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    // 1. Owner. A refusal is audited by `authorize`.
    let a = match authorize(&st, &cx, Action::OpenTerminal, "terminal").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // 2. Same origin. A WebSocket handshake is a GET, so the form middleware did not check
    //    it. The session's token must be the first message (checked in `run_session`),
    //    never part of the URL, where proxy access logs would keep it.
    if !ws_origin_ok(&headers) {
        audit(
            &st,
            who(a),
            actions::AUTHZ_DENIED,
            "terminal",
            Outcome::Denied,
            serde_json::json!({ "needed": "origin" }),
        )
        .await;
        return plain(StatusCode::FORBIDDEN, "forbidden");
    }
    if !valid_container(&name) {
        return plain(StatusCode::NOT_FOUND, "not found");
    }
    // 3. Recent re-authentication.
    match store::reauth_age_secs(&st.pool, &a.id_hash).await {
        Ok(age) => match terminal::guard(a.info.role, age) {
            Ok(()) => {}
            Err(Deny::NotOwner) => return plain(StatusCode::FORBIDDEN, "forbidden"),
            Err(Deny::NeedReauth) => {
                return plain(StatusCode::UNAUTHORIZED, "re-authentication needed");
            }
        },
        Err(e) => {
            tracing::error!("re-authentication age not read: {e}");
            return plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    }
    let server = match server_of(&st, sid).await {
        Ok(Some(s)) => s,
        Ok(None) => return plain(StatusCode::NOT_FOUND, "not found"),
        Err(()) => return plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    };
    let Ok(permit) = st.terminal_slots.clone().try_acquire_owned() else {
        return plain(StatusCode::TOO_MANY_REQUESTS, "too many terminal sessions");
    };
    let Ok(ws) = ws else {
        return plain(StatusCode::BAD_REQUEST, "not a WebSocket request");
    };
    let params = Params {
        csrf: cx.csrf.clone(),
        id: Uuid::new_v4(),
        user: a.info.user_id,
        username: a.info.username.clone(),
        id_hash: a.id_hash,
        server,
        container: name,
        ip: cx.ip.clone(),
        size: (
            q.cols.unwrap_or(DEFAULT_SIZE.0).clamp(20, 500),
            q.rows.unwrap_or(DEFAULT_SIZE.1).clamp(5, 200),
        ),
        permit,
    };
    ws.max_message_size(64 * 1024)
        .on_upgrade(move |socket| run_session(st, socket, params))
}

/// `{"type":"resize","cols":N,"rows":N}`
pub fn parse_resize(text: &str) -> Option<(u32, u32)> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    if v.get("type")?.as_str()? != "resize" {
        return None;
    }
    let n = |k: &str| u32::try_from(v.get(k)?.as_u64()?).ok();
    Some((n("cols")?, n("rows")?))
}

/// What ended a session, in one word, for the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    ShellEnded,
    ShellFailed,
    ClientClosed,
    Idle,
    MaxDuration,
    SessionEnded,
}

impl Why {
    fn code(self) -> &'static str {
        match self {
            Why::ShellEnded => "ended",
            Why::ShellFailed => "ssh_failed",
            Why::ClientClosed => "client_closed",
            Why::Idle => "idle_timeout",
            Why::MaxDuration => "max_duration",
            Why::SessionEnded => "session_ended",
        }
    }
}

/// The catalog text of a stored end reason; a code this panel does not know is shown as is.
fn reason_text(l: Locale, code: &str) -> String {
    match code {
        "ended" | "ssh_failed" | "client_closed" | "idle_timeout" | "max_duration"
        | "session_ended" | "interrupted" => {
            qalaa_core::i18n::t(l, &format!("terminal.reason.{code}"))
        }
        _ => code.to_owned(),
    }
}

/// Whether the browser session behind the terminal is still a full Owner session. A
/// failed check counts as no: a terminal is never kept open on a guess.
async fn still_owner(st: &AppState, id_hash: &[u8; 32]) -> bool {
    matches!(
        store::touch_session(
            &st.pool,
            id_hash,
            st.cfg.idle_timeout.as_secs_f64(),
            st.cfg.absolute_timeout.as_secs_f64(),
        )
        .await,
        Ok(Some(i)) if i.stage == Stage::Full && i.role.may_open_container_terminal()
    )
}

async fn run_session(st: AppState, mut socket: WebSocket, p: Params) {
    let _slot = p.permit;
    let first = match tokio::time::timeout(super::logs::FIRST_MESSAGE_WAIT, socket.recv()).await {
        Ok(Some(Ok(m))) => Some(m),
        _ => None,
    };
    if !super::logs::first_message_ok(first.as_ref(), &p.csrf) {
        audit(
            &st,
            Some((p.user, qalaa_core::role::Role::Owner)),
            actions::AUTHZ_DENIED,
            "terminal",
            Outcome::Denied,
            serde_json::json!({ "needed": "token" }),
        )
        .await;
        let _ = socket.send(close_frame(1008, "forbidden")).await;
        return;
    }
    let started = Instant::now();
    let started_unix = now_secs();
    let resource = format!("container:{}/{}", p.server.id, p.container);

    let new = NewSession {
        id: p.id,
        user_id: p.user,
        username: &p.username,
        server_id: p.server.id,
        server_name: &p.server.name,
        container: &p.container,
        ip: &p.ip,
    };
    if let Err(e) = terminal::begin(&st.pool, &new).await {
        tracing::error!("terminal session not recorded, refusing it: {e}");
        let _ = socket
            .send(close_frame(1011, "recording unavailable"))
            .await;
        return;
    }
    audit(
        &st,
        Some((p.user, qalaa_core::role::Role::Owner)),
        actions::TERMINAL_START,
        &resource,
        Outcome::Success,
        serde_json::json!({
            "session": p.id,
            "server": p.server.name,
            "container": p.container,
            "ip": p.ip,
        }),
    )
    .await;

    let (in_tx, in_rx) = mpsc::channel::<TtyIn>(64);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let docker = docker_of(&p.server);
    let container = p.container.clone();
    let size = p.size;
    let ssh = tokio::spawn(async move { docker.run_tty(&container, size, in_rx, out_tx).await });

    let title = format!("{}@{}", p.container, p.server.name);
    let mut rec = Recorder::new(p.size.0, p.size.1, started_unix, &title);
    let (mut bytes_in, mut bytes_out) = (0i64, 0i64);
    let mut last_input = Instant::now();
    let mut last_checkpoint = Instant::now();
    let mut last_recheck = Instant::now();
    let mut saved_len = 0usize;
    let mut tick = tokio::time::interval(TICK);

    let why = loop {
        tokio::select! {
            msg = socket.recv() => match msg {
                Some(Ok(Message::Binary(b))) => {
                    last_input = Instant::now();
                    bytes_in += i64::try_from(b.len()).unwrap_or(0);
                    rec.event(started.elapsed().as_secs_f64(), Stream::In, &b);
                    if in_tx.send(TtyIn::Data(b.to_vec())).await.is_err() {
                        break Why::ShellEnded;
                    }
                }
                Some(Ok(Message::Text(text))) => {
                    if let Some((cols, rows)) = parse_resize(text.as_str()) {
                        let _ = in_tx.send(TtyIn::Resize { cols, rows }).await;
                    }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Close(_)) | Err(_)) | None => break Why::ClientClosed,
            },
            out = out_rx.recv() => match out {
                Some(bytes) => {
                    bytes_out += i64::try_from(bytes.len()).unwrap_or(0);
                    rec.event(started.elapsed().as_secs_f64(), Stream::Out, &bytes);
                    if socket.send(Message::Binary(bytes.into())).await.is_err() {
                        break Why::ClientClosed;
                    }
                }
                None => break Why::ShellEnded,
            },
            _ = tick.tick() => {
                if last_input.elapsed() >= Duration::from_secs(terminal::IDLE_SECS) {
                    break Why::Idle;
                }
                if started.elapsed() >= Duration::from_secs(terminal::MAX_SECS) {
                    break Why::MaxDuration;
                }
                if last_recheck.elapsed() >= SESSION_RECHECK_EVERY {
                    last_recheck = Instant::now();
                    if !still_owner(&st, &p.id_hash).await {
                        break Why::SessionEnded;
                    }
                }
                if last_checkpoint.elapsed() >= CHECKPOINT_EVERY && rec.cast().len() != saved_len {
                    last_checkpoint = Instant::now();
                    saved_len = rec.cast().len();
                    save(&st, p.id, &rec, bytes_in, bytes_out).await;
                }
            }
        }
    };

    // Ends the shell: the SSH side stops when its input sender is gone.
    drop(in_tx);
    let shell = tokio::time::timeout(Duration::from_secs(5), ssh).await;
    let why = match (why, shell) {
        (Why::ShellEnded, Ok(Ok(Err(e)))) => {
            tracing::warn!("terminal shell on {} failed: {e}", p.server.name);
            Why::ShellFailed
        }
        (w, _) => w,
    };
    let _ = socket.send(close_frame(1000, why.code())).await;

    let sealed = rec.seal(&st.vault, p.id);
    let last = sealed.as_ref().ok().map(|s| Progress {
        sealed: s,
        bytes_in,
        bytes_out,
        truncated: rec.truncated(),
    });
    if sealed.is_err() {
        tracing::error!("terminal recording of {} could not be sealed", p.id);
    }
    let duration = match terminal::finish(&st.pool, p.id, why.code(), last.as_ref()).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("terminal session {} not closed in the database: {e}", p.id);
            None
        }
    };
    audit(
        &st,
        Some((p.user, qalaa_core::role::Role::Owner)),
        actions::TERMINAL_END,
        &resource,
        Outcome::Success,
        serde_json::json!({
            "session": p.id,
            "server": p.server.name,
            "container": p.container,
            "duration_secs": duration,
            "reason": why.code(),
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "recording_truncated": rec.truncated(),
        }),
    )
    .await;
}

fn close_frame(code: u16, reason: &str) -> Message {
    Message::Close(Some(CloseFrame {
        code,
        reason: reason.to_owned().into(),
    }))
}

async fn save(st: &AppState, id: Uuid, rec: &Recorder, bytes_in: i64, bytes_out: i64) {
    match rec.seal(&st.vault, id) {
        Ok(sealed) => {
            let p = Progress {
                sealed: &sealed,
                bytes_in,
                bytes_out,
                truncated: rec.truncated(),
            };
            if let Err(e) = terminal::checkpoint(&st.pool, id, &p).await {
                tracing::error!("terminal checkpoint of {id} failed: {e}");
            }
        }
        Err(_) => tracing::error!("terminal checkpoint of {id} could not be sealed"),
    }
}

// ---- recordings ------------------------------------------------------------

fn duration_text(started: i64, ended: Option<i64>) -> String {
    ended.map_or_else(|| "-".to_owned(), |e| format!("{}s", (e - started).max(0)))
}

const SESSIONS_PAGE: i64 = 200;

#[derive(Deserialize, Default)]
pub struct SessionsQuery {
    before: Option<Uuid>,
}

pub async fn sessions_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<SessionsQuery>,
) -> Response {
    if let Err(r) = gate(&st, &cx, "/terminal-sessions").await {
        return r;
    }
    let l = cx.locale;
    let rows = match terminal::list(&st.pool, SESSIONS_PAGE, q.before).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("terminal sessions not listed: {e}");
            return internal(l);
        }
    };
    let mut body = String::new();
    if rows.is_empty() {
        body.push_str(&format!("<p>{}</p>", esc(&t(l, "terminal.sessions.empty"))));
    } else {
        let heads: String = [
            "monitoring.col.time",
            "terminal.col.user",
            "terminal.col.server",
            "terminal.col.container",
            "terminal.col.ip",
            "terminal.col.duration",
            "terminal.col.reason",
            "monitoring.col.actions",
        ]
        .iter()
        .map(|k| format!("<th scope=\"col\">{}</th>", esc(&t(l, k))))
        .collect();
        body.push_str(&format!("<table><tr>{heads}</tr>"));
        for r in &rows {
            let replay = if r.has_recording {
                // A recording that is still being written cannot be deleted yet.
                let delete = if r.ended_at.is_some() {
                    form(
                        &format!("/terminal-sessions/{}/delete", r.id),
                        &cx.csrf,
                        &submit(l, "terminal.recording.delete"),
                    )
                } else {
                    String::new()
                };
                format!(
                    "<a href=\"/terminal-sessions/{}\">{}</a>{delete}",
                    r.id,
                    esc(&t(l, "terminal.replay"))
                )
            } else if r.recording_deleted {
                esc(&t(l, "terminal.recording.deleted"))
            } else {
                "-".to_owned()
            };
            body.push_str(&format!(
                "<tr><td><span dir=\"ltr\">{}</span></td><td>{}</td><td>{}</td><td><code>{}</code></td>\
                 <td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{replay}</td></tr>",
                time(&utc_text(r.started_at)),
                esc(&r.username),
                esc(&r.server_name),
                esc(&r.container),
                esc(&r.ip),
                esc(&duration_text(r.started_at, r.ended_at)),
                esc(&r.end_reason.as_deref().map_or_else(|| "-".to_owned(), |c| reason_text(l, c))),
            ));
        }
        body.push_str("</table>");
        if let Some(last) = rows.last()
            && i64::try_from(rows.len()).is_ok_and(|n| n == SESSIONS_PAGE)
        {
            body.push_str(&format!(
                "<p><a href=\"/terminal-sessions?before={}\">{}</a></p>",
                last.id,
                esc(&t(l, "list.older"))
            ));
        }
    }
    page(l, StatusCode::OK, "terminal.sessions", &nav(&cx), &body)
}

pub async fn replay_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = gate(&st, &cx, &format!("/terminal-sessions/{id}")).await {
        return r;
    }
    let l = cx.locale;
    let row = match terminal::get(&st.pool, id).await {
        Ok(Some(r)) if r.has_recording => r,
        Ok(_) => return not_found(l),
        Err(e) => {
            tracing::error!("terminal session not read: {e}");
            return internal(l);
        }
    };
    let truncated = if row.truncated {
        format!("<p>{}</p>", esc(&t(l, "terminal.truncated")))
    } else {
        String::new()
    };
    let body = format!(
        "<p>{} <code>{}</code> / {}, {}</p>{truncated}\
         <p><a href=\"/terminal-sessions/{id}/cast\" download=\"session-{id}.cast\">{}</a></p>\
         <pre id=\"term\" aria-label=\"{label}\" data-cast=\"/terminal-sessions/{id}/cast\" \
         data-closed=\"{closed}\" data-failed=\"{failed}\"></pre>\
         <noscript><p>{noscript}</p></noscript><script src=\"/terminal/term.js\"></script>",
        esc(&row.server_name),
        esc(&row.container),
        esc(&row.username),
        time(&utc_text(row.started_at)),
        esc(&t(l, "terminal.download")),
        label = esc(&t(l, "terminal.label")),
        closed = esc(&t(l, "terminal.replay.end")),
        failed = esc(&t(l, "terminal.replay.failed")),
        noscript = esc(&t(l, "terminal.noscript")),
    );
    with_terminal_csp(page(l, StatusCode::OK, "terminal.replay", &nav(&cx), &body))
}

/// Deletes one recording and keeps the session row. Owner only, with the same recent
/// confirmation as opening a recording. The audit row says who and which session, never
/// what was recorded.
pub async fn recording_delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match gate(&st, &cx, "/terminal-sessions").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let resource = format!("terminal-session:{id}");
    match terminal::delete_recording(&st.pool, id).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::TERMINAL_RECORDING_DELETE,
                &resource,
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/terminal-sessions")
        }
        // No such session, still live, no recording, or already deleted.
        Ok(false) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("terminal recording {id} not deleted: {e}");
            audit(
                &st,
                who(a),
                actions::TERMINAL_RECORDING_DELETE,
                &resource,
                Outcome::Failure,
                serde_json::json!({}),
            )
            .await;
            internal(cx.locale)
        }
    }
}

pub async fn cast_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match gate(&st, &cx, &format!("/terminal-sessions/{id}")).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let sealed = match terminal::sealed_recording(&st.pool, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("terminal recording not read: {e}");
            return internal(cx.locale);
        }
    };
    let Ok(cast) = terminal::open_recording(&st.vault, id, &sealed) else {
        tracing::error!("terminal recording {id} could not be opened");
        return internal(cx.locale);
    };
    audit(
        &st,
        who(a),
        actions::TERMINAL_REPLAY,
        &format!("terminal-session:{id}"),
        Outcome::Success,
        serde_json::json!({}),
    )
    .await;
    let mut r = cast.into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-asciicast; charset=utf-8"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"session-{id}.cast\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_return_address_stays_inside_the_terminal_area() {
        let id = "0b0a0a0a-0000-4000-8000-00000000000a";
        let ok = [
            "/terminal".to_owned(),
            format!("/terminal/{id}"),
            format!("/terminal/{id}/web-1"),
            "/terminal-sessions".to_owned(),
            format!("/terminal-sessions/{id}"),
            format!("/servers/{id}/recover"),
            "/servers/key".to_owned(),
        ];
        for n in &ok {
            assert_eq!(safe_next(n), n);
        }
        for bad in [
            "",
            "/",
            "/login",
            "//evil.example/terminal",
            "/terminal//evil.example",
            "https://evil.example/terminal",
            "/terminal/..%2f",
            "/terminal/../x",
            "/terminal\\evil",
            "/terminal?x=1",
            "/terminal/a b",
            "/servers/abc/other",
            "/servers/abc//recover",
            "/servers/abc/recover?x=1",
            "/terminalx\r\nSet-Cookie: a=b",
        ] {
            let got = safe_next(bad);
            assert!(
                got == "/terminal" || ok.iter().any(|o| o == got),
                "{bad:?} -> {got:?}"
            );
            assert!(!got.contains("evil"), "{bad:?}");
        }
        assert_eq!(
            safe_next(&format!("/terminal/{}", "a".repeat(400))),
            "/terminal"
        );
    }

    #[test]
    fn a_handshake_without_an_origin_or_from_another_site_is_refused() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("panel.example:443"));
        assert!(
            !ws_origin_ok(&h),
            "a browser always sends Origin on a WebSocket"
        );
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://panel.example:443"),
        );
        assert!(ws_origin_ok(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!ws_origin_ok(&h));
        h.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!ws_origin_ok(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://panel.example:443"),
        );
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!ws_origin_ok(&h));
    }

    #[test]
    fn resize_messages_are_read_strictly() {
        assert_eq!(
            parse_resize(r#"{"type":"resize","cols":120,"rows":40}"#),
            Some((120, 40))
        );
        for bad in [
            "",
            "resize",
            r#"{"type":"other","cols":1,"rows":1}"#,
            r#"{"type":"resize","cols":-1,"rows":1}"#,
            r#"{"type":"resize","cols":"80","rows":24}"#,
            r#"{"type":"resize","cols":80}"#,
            r#"{"type":"resize","cols":99999999999,"rows":1}"#,
        ] {
            assert_eq!(parse_resize(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_terminal_policy_allows_one_script_from_this_origin_and_nothing_else() {
        assert!(TERMINAL_CSP.contains("script-src 'self'"));
        assert!(
            !TERMINAL_CSP.contains("unsafe-inline'")
                || TERMINAL_CSP.contains("style-src 'unsafe-inline'")
        );
        assert!(!TERMINAL_CSP.contains("script-src 'unsafe"));
        assert!(TERMINAL_CSP.contains("frame-ancestors 'none'"));
        assert!(TERMINAL_CSP.contains("default-src 'none'"));
    }

    #[test]
    fn the_script_writes_text_only_with_textcontent() {
        assert!(TERM_JS.contains("textContent"));
        assert!(
            !TERM_JS.contains("innerHTML")
                && !TERM_JS.contains("eval(")
                && !TERM_JS.contains("document.write(")
        );
    }

    #[test]
    fn durations_are_shown_in_seconds() {
        assert_eq!(duration_text(100, Some(175)), "75s");
        assert_eq!(duration_text(100, None), "-");
        assert_eq!(duration_text(100, Some(50)), "0s");
    }

    #[test]
    fn every_end_reason_is_a_distinct_word() {
        let all = [
            Why::ShellEnded,
            Why::ShellFailed,
            Why::ClientClosed,
            Why::Idle,
            Why::MaxDuration,
            Why::SessionEnded,
        ];
        let set: std::collections::BTreeSet<_> = all.iter().map(|w| w.code()).collect();
        assert_eq!(set.len(), all.len());
        for code in all.iter().map(|w| w.code()).chain(["interrupted"]) {
            for l in Locale::ALL {
                let text = reason_text(l, code);
                assert!(text != code && !text.contains('.'), "{code}: {text}");
            }
        }
        assert_eq!(reason_text(Locale::En, "new_code"), "new_code");
    }
}
