//! Server list with a live `docker version` status, and the add flow that pins the
//! SSH host key only after the operator has seen and confirmed its fingerprint.

use std::path::PathBuf;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::builds;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::runtime::{Runtime, RuntimeError};
use qalaa_core::store::{self, ServerRecord};
use qalaa_ssh::{KeyFiles, SshDocker, SshTarget, fetch_host_key_fingerprint};
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::common::{audit, authorize, internal, nav, not_found, who};
use super::confirm;
use super::ctx::Ctx;
use super::deploy::refused;
use super::html::{
    alert, empty_state, err_if, esc, field_err, form, form_l, hidden, page, redirect, submit,
    submit_danger, submit_quiet,
};
use super::state::AppState;

const STATUS_TIMEOUT: Duration = Duration::from_secs(10);

enum Status {
    Online(String),
    HostKeyRefused,
    KeyNeedsPassphrase,
    KeyWrongPassphrase,
    KeyRejected,
    DockerMissing,
    DockerDenied,
    DockerFailed,
    Unreachable,
}

/// The file with the passphrase of the SSH keys (`QALAA_SSH_KEY_PASSPHRASE_FILE`), set once
/// at start. A global because `docker_of` is called from every worker and page, and the
/// passphrase belongs to the panel, not to one server.
static PASSPHRASE_FILE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub(super) fn set_passphrase_file(path: Option<&std::path::Path>) {
    if let Some(p) = path {
        let _ = PASSPHRASE_FILE.set(p.to_path_buf());
    }
}

pub(super) fn passphrase_file() -> Option<PathBuf> {
    PASSPHRASE_FILE.get().cloned()
}

/// The key file at `private_key`, with the passphrase file when one is configured.
pub(super) fn key_files(private_key: PathBuf) -> KeyFiles {
    KeyFiles {
        private_key,
        passphrase_file: passphrase_file(),
    }
}

/// The pinned SSH connection for a stored server.
pub fn docker_of(rec: &ServerRecord) -> SshDocker {
    SshDocker::new(
        SshTarget {
            host: rec.host.clone(),
            port: rec.port,
            user: rec.ssh_user.clone(),
            pinned_fingerprint: rec.host_key_fingerprint.clone(),
        },
        key_files(PathBuf::from(&rec.ssh_key_path)),
    )
}

async fn check_status(rec: ServerRecord) -> Status {
    let docker = docker_of(&rec);
    match tokio::time::timeout(STATUS_TIMEOUT, docker.engine_version()).await {
        Ok(Ok(v)) => Status::Online(v),
        Ok(Err(e)) => {
            tracing::warn!("status check failed for {}: {e}", rec.name);
            failure_status(&e)
        }
        Err(_) => Status::Unreachable,
    }
}

/// What a failed `docker version` says about the server. A `Command` error means the login
/// worked and the command did not.
fn failure_status(e: &RuntimeError) -> Status {
    match e {
        RuntimeError::HostKey(_) => Status::HostKeyRefused,
        RuntimeError::Connection(m) if m.starts_with(qalaa_ssh::KEY_NEEDS_PASSPHRASE) => {
            Status::KeyNeedsPassphrase
        }
        RuntimeError::Connection(m) if m.starts_with(qalaa_ssh::KEY_WRONG_PASSPHRASE) => {
            Status::KeyWrongPassphrase
        }
        RuntimeError::Connection(m) if m == qalaa_ssh::AUTH_REJECTED => Status::KeyRejected,
        RuntimeError::Command(m) if m == "timed out" => Status::Unreachable,
        RuntimeError::Command(m) if m.starts_with("exit status 127:") => Status::DockerMissing,
        RuntimeError::Command(m) if m.contains("permission denied") => Status::DockerDenied,
        RuntimeError::Command(_) => Status::DockerFailed,
        _ => Status::Unreachable,
    }
}

/// Shown on the confirmation page when the login or Docker does not work. Saving is still
/// allowed, but only with the box ticked.
fn problem_box(l: Locale, problem: Option<&Status>) -> String {
    let Some(p) = problem else {
        return String::new();
    };
    format!(
        "<p role=\"alert\"><strong>{}</strong></p><p>{}</p><p><label><input type=\"checkbox\" name=\"save_anyway\" value=\"1\" required> {}</label></p>",
        status_cell(l, p),
        esc(&t(l, "servers.check.failed")),
        esc(&t(l, "servers.check.save_anyway")),
    )
}

fn status_cell(l: Locale, s: &Status) -> String {
    match s {
        Status::Online(v) => format!("{} ({})", esc(&t(l, "servers.status.online")), esc(v)),
        Status::HostKeyRefused => esc(&t(l, "servers.status.hostkey")),
        Status::KeyNeedsPassphrase => esc(&t(l, "servers.status.key_passphrase_missing")),
        Status::KeyWrongPassphrase => esc(&t(l, "servers.status.key_passphrase_wrong")),
        Status::KeyRejected => esc(&t(l, "servers.status.key_rejected")),
        Status::DockerMissing => esc(&t(l, "servers.status.docker_missing")),
        Status::DockerDenied => esc(&t(l, "servers.status.docker_denied")),
        Status::DockerFailed => esc(&t(l, "servers.status.docker_failed")),
        Status::Unreachable => esc(&t(l, "servers.status.unreachable")),
    }
}

pub async fn list_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewServers, "servers").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let records = match store::list_server_records(&st.pool).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("list servers failed: {e}");
            return page(
                l,
                StatusCode::INTERNAL_SERVER_ERROR,
                "servers.title",
                &nav(&cx),
                &alert(l, "servers.error"),
            );
        }
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageServers);
    let builder_ids = builds::builder_ids(&st.pool).await.unwrap_or_else(|e| {
        tracing::error!("list builders failed: {e}");
        Vec::new()
    });
    let tasks: Vec<_> = records
        .iter()
        .cloned()
        .map(|r| tokio::spawn(check_status(r)))
        .collect();
    let mut rows = String::new();
    for (rec, task) in records.iter().zip(tasks) {
        let status = task.await.unwrap_or(Status::Unreachable);
        let is_builder = builder_ids.contains(&rec.id);
        let remove = if can_manage {
            let toggle = form(
                &format!("/servers/{}/builder", rec.id),
                &cx.csrf,
                &format!(
                    "{}{}",
                    hidden("on", if is_builder { "0" } else { "1" }),
                    submit_quiet(
                        l,
                        if is_builder {
                            "servers.builder_off"
                        } else {
                            "servers.builder_on"
                        }
                    )
                ),
            );
            let remove = form(
                &format!("/servers/{}/remove", rec.id),
                &cx.csrf,
                &submit_danger(l, "servers.remove"),
            );
            format!("{toggle}{remove}")
        } else {
            String::new()
        };
        let edit = if can_manage {
            format!(
                " <a href=\"/servers/{}/edit\">{}</a>",
                rec.id,
                esc(&t(l, "servers.edit.link"))
            )
        } else {
            String::new()
        };
        let badge = if is_builder {
            format!(" ({})", esc(&t(l, "servers.builder_badge")))
        } else {
            String::new()
        };
        let recover = if policy::allowed(a.info.role, Action::RestoreBackups) {
            format!(
                " <a href=\"/servers/{}/recover\">{}</a>",
                rec.id,
                esc(&t(l, "recover.open"))
            )
        } else {
            String::new()
        };
        let forget = if policy::allowed(a.info.role, Action::ForgetServers) {
            format!(
                " <a href=\"/servers/{}/forget\">{}</a>",
                rec.id,
                esc(&t(l, "servers.forget.link"))
            )
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<tr><td class=\"nw\">{}{badge}</td><td class=\"mono nw\">{}</td><td class=\"mono nw\">{}</td><td>{}</td>{}<td><a href=\"/servers/{}/containers\">{}</a> <a href=\"/servers/{}/cleanup\">{}</a> <a href=\"/servers/{}/security\">{}</a>{recover}{edit}{forget} {remove}</td></tr>",
            esc(&rec.name),
            esc(&rec.host),
            rec.port,
            status_cell(l, &status),
            fingerprint_cell(&rec.host_key_fingerprint),
            rec.id,
            esc(&t(l, "servers.containers")),
            rec.id,
            esc(&t(l, "servers.cleanup")),
            rec.id,
            esc(&t(l, "servers.security")),
        ));
    }
    let add = if can_manage {
        format!(
            "<p><a href=\"/servers/new\">{}</a></p>",
            esc(&t(l, "servers.add"))
        )
    } else {
        String::new()
    };
    let body = if records.is_empty() && can_manage {
        empty_state(
            l,
            "servers.empty_title",
            "servers.empty",
            "/servers/new",
            "servers.add",
        )
    } else if records.is_empty() {
        format!("<p>{}</p>", esc(&t(l, "servers.empty")))
    } else {
        format!("<table>{}<tbody>{rows}</tbody></table>{add}", table_head(l))
    };
    page(l, StatusCode::OK, "servers.title", &nav(&cx), &body)
}

/// The pinned key as a short prefix, with the whole value in the tooltip. The edit page shows it whole.
fn fingerprint_cell(fp: &str) -> String {
    let short = super::apps::short(fp);
    let dots = if short.len() < fp.len() {
        "\u{2026}"
    } else {
        ""
    };
    format!(
        "<td class=\"mono nw\" title=\"{}\">{}{dots}</td>",
        esc(fp),
        esc(short)
    )
}

/// Every header cell has a label, the last column included.
fn table_head(l: Locale) -> String {
    let cols = [
        "servers.col.name",
        "servers.col.host",
        "servers.col.port",
        "servers.col.status",
        "servers.col.fingerprint",
        "servers.col.actions",
    ];
    let th: String = cols
        .iter()
        .map(|k| format!("<th scope=\"col\">{}</th>", esc(&t(l, k))))
        .collect();
    format!("<thead><tr>{th}</tr></thead>")
}

// ---- add -------------------------------------------------------------------

#[derive(Deserialize)]
pub struct NewServer {
    name: String,
    host: String,
    port: String,
    user: String,
    key_path: String,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    save_anyway: String,
}

/// Validated input. The error is the i18n key to show.
pub fn validate(f: &NewServer) -> Result<ServerRecord, &'static str> {
    let name = f.name.trim();
    let host = f.host.trim();
    let user = f.user.trim();
    let key_path = f.key_path.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err("servers.invalid.name");
    }
    let host_ok = (1..=255).contains(&host.len())
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    if !host_ok {
        return Err("servers.invalid.host");
    }
    let port: u16 = f
        .port
        .trim()
        .parse()
        .ok()
        .filter(|p| *p >= 1)
        .ok_or("servers.invalid.port")?;
    let user_ok = (1..=64).contains(&user.len())
        && user
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && user
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'));
    if !user_ok {
        return Err("servers.invalid.user");
    }
    if key_path.is_empty() || key_path.len() > 512 || key_path.chars().any(char::is_control) {
        return Err("servers.invalid.key");
    }
    Ok(ServerRecord {
        id: Uuid::nil(),
        name: name.to_owned(),
        host: host.to_owned(),
        port,
        ssh_user: user.to_owned(),
        ssh_key_path: key_path.to_owned(),
        host_key_fingerprint: f.fingerprint.trim().to_owned(),
    })
}

fn new_form(
    cx: &Ctx,
    status: StatusCode,
    error_key: Option<&str>,
    v: Option<&NewServer>,
    default_key: &str,
) -> Response {
    let l = cx.locale;
    let g = |f: fn(&NewServer) -> &str| v.map_or("", f);
    let inner = format!(
        "<p>{}</p><p><a href=\"/servers/key\">{}</a></p>{}{}{}{}{}{}{}",
        esc(&t(l, "servers.add_intro")),
        esc(&t(l, "servers.key_link")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field_err(
            l,
            "servers.field.name",
            "name",
            "text",
            g(|n| &n.name),
            "required maxlength=\"100\"",
            err_if(
                error_key,
                &["servers.invalid.name", "servers.invalid.duplicate"]
            )
        ),
        field_err(
            l,
            "servers.field.host",
            "host",
            "text",
            g(|n| &n.host),
            "required maxlength=\"255\" dir=\"ltr\"",
            err_if(error_key, &["servers.invalid.host"])
        ),
        field_err(
            l,
            "servers.field.port",
            "port",
            "number",
            if v.is_some() { g(|n| &n.port) } else { "22" },
            "required min=\"1\" max=\"65535\"",
            err_if(error_key, &["servers.invalid.port"])
        ),
        field_err(
            l,
            "servers.field.user",
            "user",
            "text",
            g(|n| &n.user),
            "required maxlength=\"64\" dir=\"ltr\"",
            err_if(error_key, &["servers.invalid.user"])
        ),
        field_err(
            l,
            "servers.field.key_path",
            "key_path",
            "text",
            if v.is_some() {
                g(|n| &n.key_path)
            } else {
                default_key
            },
            "required maxlength=\"512\" dir=\"ltr\"",
            err_if(error_key, &["servers.invalid.key"])
        ),
        submit(l, "servers.connect"),
    );
    page(
        l,
        status,
        "servers.add",
        &nav(cx),
        &form_l(l, "/servers/new", &cx.csrf, &inner),
    )
}

pub async fn new_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    match authorize(&st, &cx, Action::ManageServers, "servers").await {
        Ok(_) => new_form(
            &cx,
            StatusCode::OK,
            None,
            None,
            &st.cfg.ssh_key_path.to_string_lossy(),
        ),
        Err(r) => r,
    }
}

/// Step 1: connect once, show the fingerprint, change nothing.
pub async fn new_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<NewServer>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageServers, "servers").await {
        return r;
    }
    let rec = match validate(&f) {
        Ok(r) => r,
        Err(k) => return new_form(&cx, StatusCode::UNPROCESSABLE_ENTITY, Some(k), Some(&f), ""),
    };
    let fp = match fetch_host_key_fingerprint(&rec.host, rec.port).await {
        Ok(fp) => fp,
        Err(e) => {
            tracing::warn!("host key probe failed for {}: {e}", rec.host);
            return new_form(
                &cx,
                StatusCode::BAD_GATEWAY,
                Some("servers.unreachable"),
                Some(&f),
                "",
            );
        }
    };
    confirm_page(&cx, &rec, &fp, None)
}

fn confirm_page(cx: &Ctx, rec: &ServerRecord, fp: &str, problem: Option<&Status>) -> Response {
    let l = cx.locale;
    let inner = format!(
        "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p>{}{}{}{}{}{}{}{}",
        esc(&t(l, "servers.confirm_intro")),
        esc(fp),
        esc(&t(l, "servers.confirm_warning")),
        hidden("name", &rec.name),
        hidden("host", &rec.host),
        hidden("port", &rec.port.to_string()),
        hidden("user", &rec.ssh_user),
        hidden("key_path", &rec.ssh_key_path),
        hidden("fingerprint", fp),
        problem_box(l, problem),
        submit(l, "servers.confirm"),
    );
    page(
        l,
        StatusCode::OK,
        "servers.confirm_title",
        &nav(cx),
        &form("/servers/confirm", &cx.csrf, &inner),
    )
}

/// Step 2: the operator confirmed. Re-check that the key is still the one they saw,
/// then save the pin.
pub async fn confirm_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<NewServer>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageServers, "servers").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let rec = match validate(&f) {
        Ok(r) if r.host_key_fingerprint.starts_with("SHA256:") => r,
        Ok(_) => {
            return new_form(
                &cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("error.bad_request"),
                Some(&f),
                "",
            );
        }
        Err(k) => return new_form(&cx, StatusCode::UNPROCESSABLE_ENTITY, Some(k), Some(&f), ""),
    };
    let resource = format!("server:{}", rec.name);
    let now = fetch_host_key_fingerprint(&rec.host, rec.port).await;
    if now.as_deref().ok() != Some(rec.host_key_fingerprint.as_str()) {
        audit(
            &st,
            who(a),
            actions::SERVER_ADD,
            &resource,
            Outcome::Failure,
            serde_json::json!({ "reason": "host key changed before confirmation" }),
        )
        .await;
        return new_form(
            &cx,
            StatusCode::CONFLICT,
            Some("servers.key_changed"),
            Some(&f),
            "",
        );
    }
    if f.save_anyway.is_empty() {
        let status = check_status(rec.clone()).await;
        if !matches!(status, Status::Online(_)) {
            return confirm_page(&cx, &rec, &rec.host_key_fingerprint, Some(&status));
        }
    }
    // Not while a key rotation tests or switches: that list must not change under it.
    let _rotation = st.key_rotation.lock().await;
    match store::add_server(&st.pool, &rec).await {
        Ok(true) => {
            audit(&st, who(a), actions::SERVER_ADD, &resource, Outcome::Success, serde_json::json!({ "host": rec.host, "port": rec.port, "fingerprint": rec.host_key_fingerprint })).await;
            redirect("/")
        }
        Ok(false) => new_form(
            &cx,
            StatusCode::CONFLICT,
            Some("servers.invalid.duplicate"),
            Some(&f),
            "",
        ),
        Err(e) => {
            tracing::error!("add server failed: {e}");
            internal(cx.locale)
        }
    }
}

// ---- edit ------------------------------------------------------------------

#[derive(Deserialize)]
pub struct EditServer {
    host: String,
    port: String,
    user: String,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    save_anyway: String,
}

/// The validated new target of an existing server. Name and key path stay as they are,
/// and the rules are the ones the add form uses.
fn edit_record(old: &ServerRecord, f: &EditServer) -> Result<ServerRecord, &'static str> {
    let rec = validate(&NewServer {
        name: old.name.clone(),
        host: f.host.clone(),
        port: f.port.clone(),
        user: f.user.clone(),
        key_path: old.ssh_key_path.clone(),
        fingerprint: f.fingerprint.clone(),
        save_anyway: String::new(),
    })?;
    Ok(ServerRecord { id: old.id, ..rec })
}

/// A key may be pinned only if it is the very one the operator confirmed.
fn pin_holds(now: Option<&str>, confirmed: &str) -> bool {
    confirmed.starts_with("SHA256:") && now == Some(confirmed)
}

fn edit_form(
    cx: &Ctx,
    status: StatusCode,
    error_key: Option<&str>,
    old: &ServerRecord,
    v: Option<&EditServer>,
) -> Response {
    let l = cx.locale;
    let host = v.map_or(old.host.as_str(), |f| f.host.as_str());
    let port = v.map_or_else(|| old.port.to_string(), |f| f.port.clone());
    let user = v.map_or(old.ssh_user.as_str(), |f| f.user.as_str());
    let inner = format!(
        "<p>{}</p><p>{} <code class=\"mono\" dir=\"ltr\">{}</code></p>{}{}{}{}{}",
        esc(&t(l, "servers.edit.intro")),
        esc(&t(l, "servers.edit.current_key")),
        esc(&old.host_key_fingerprint),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field_err(
            l,
            "servers.field.host",
            "host",
            "text",
            host,
            "required maxlength=\"255\" dir=\"ltr\"",
            err_if(error_key, &["servers.invalid.host"])
        ),
        field_err(
            l,
            "servers.field.port",
            "port",
            "number",
            &port,
            "required min=\"1\" max=\"65535\"",
            err_if(error_key, &["servers.invalid.port"])
        ),
        field_err(
            l,
            "servers.field.user",
            "user",
            "text",
            user,
            "required maxlength=\"64\" dir=\"ltr\"",
            err_if(error_key, &["servers.invalid.user"])
        ),
        submit(l, "servers.connect"),
    );
    let body = format!(
        "<h2>{}: {}</h2>{}",
        esc(&t(l, "servers.edit.title")),
        esc(&old.name),
        form_l(l, &format!("/servers/{}/edit", old.id), &cx.csrf, &inner),
    );
    page(l, status, "servers.edit.title", &nav(cx), &body)
}

async fn server_or_error(st: &AppState, cx: &Ctx, id: Uuid) -> Result<ServerRecord, Response> {
    match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => {
            tracing::error!("server lookup failed: {e}");
            Err(internal(cx.locale))
        }
    }
}

pub async fn edit_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageServers, &format!("server:{id}")).await {
        return r;
    }
    match server_or_error(&st, &cx, id).await {
        Ok(old) => edit_form(&cx, StatusCode::OK, None, &old, None),
        Err(r) => r,
    }
}

/// Step 1: connect once to the new target and show its key next to the pinned one.
/// Nothing is changed.
pub async fn edit_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<EditServer>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageServers, &format!("server:{id}")).await {
        return r;
    }
    let old = match server_or_error(&st, &cx, id).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rec = match edit_record(&old, &f) {
        Ok(r) => r,
        Err(k) => {
            return edit_form(
                &cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(k),
                &old,
                Some(&f),
            );
        }
    };
    let fp = match fetch_host_key_fingerprint(&rec.host, rec.port).await {
        Ok(fp) => fp,
        Err(e) => {
            tracing::warn!("host key probe failed for {}: {e}", rec.host);
            return edit_form(
                &cx,
                StatusCode::BAD_GATEWAY,
                Some("servers.unreachable"),
                &old,
                Some(&f),
            );
        }
    };
    edit_confirm_page(&cx, &old, &rec, &fp, None)
}

fn edit_confirm_page(
    cx: &Ctx,
    old: &ServerRecord,
    rec: &ServerRecord,
    fp: &str,
    problem: Option<&Status>,
) -> Response {
    let id = old.id;
    let l = cx.locale;
    let verdict = if fp == old.host_key_fingerprint {
        "servers.edit.same_key"
    } else {
        "servers.edit.changed_key"
    };
    let inner = format!(
        "<p>{}</p><p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p><p><code dir=\"ltr\">{}</code></p><p><strong>{}</strong></p><p>{}</p>{}{}{}{}{}{}",
        esc(&t(l, "servers.confirm_intro")),
        esc(&t(l, "servers.edit.current_key")),
        esc(&old.host_key_fingerprint),
        esc(&t(l, "servers.edit.new_key")),
        esc(fp),
        esc(&t(l, verdict)),
        esc(&t(l, "servers.confirm_warning")),
        hidden("host", &rec.host),
        hidden("port", &rec.port.to_string()),
        hidden("user", &rec.ssh_user),
        hidden("fingerprint", fp),
        problem_box(l, problem),
        submit(l, "servers.confirm"),
    );
    page(
        l,
        StatusCode::OK,
        "servers.confirm_title",
        &nav(cx),
        &form(&format!("/servers/{id}/edit/confirm"), &cx.csrf, &inner),
    )
}

/// Step 2: the operator confirmed. The new key is checked again and pinned only if it is
/// still the one they saw. Otherwise the stored target and pin stay as they were.
pub async fn edit_confirm_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<EditServer>,
) -> Response {
    let resource = format!("server:{id}");
    let a = match authorize(&st, &cx, Action::ManageServers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let old = match server_or_error(&st, &cx, id).await {
        Ok(o) => o,
        Err(r) => return r,
    };
    let rec = match edit_record(&old, &f) {
        Ok(r) => r,
        Err(k) => {
            return edit_form(
                &cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(k),
                &old,
                Some(&f),
            );
        }
    };
    let now = fetch_host_key_fingerprint(&rec.host, rec.port).await;
    if !pin_holds(now.as_deref().ok(), &rec.host_key_fingerprint) {
        audit(
            &st,
            who(a),
            actions::SERVER_EDIT,
            &resource,
            Outcome::Failure,
            serde_json::json!({
                "old_host": old.host, "new_host": rec.host,
                "reason": "host key changed or was not confirmed",
            }),
        )
        .await;
        return edit_form(
            &cx,
            StatusCode::CONFLICT,
            Some("servers.key_changed"),
            &old,
            Some(&f),
        );
    }
    if f.save_anyway.is_empty() {
        let status = check_status(rec.clone()).await;
        if !matches!(status, Status::Online(_)) {
            return edit_confirm_page(&cx, &old, &rec, &rec.host_key_fingerprint, Some(&status));
        }
    }
    let _rotation = st.key_rotation.lock().await;
    let saved = store::update_server_target(
        &st.pool,
        &old,
        &rec.host,
        rec.port,
        &rec.ssh_user,
        &rec.host_key_fingerprint,
    )
    .await;
    match saved {
        Ok(store::TargetUpdate::Done) => {
            audit(
                &st,
                who(a),
                actions::SERVER_EDIT,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "old_host": old.host, "old_port": old.port, "old_user": old.ssh_user,
                    "new_host": rec.host, "new_port": rec.port, "new_user": rec.ssh_user,
                }),
            )
            .await;
            redirect("/")
        }
        Ok(store::TargetUpdate::Changed) => {
            refused(&cx, StatusCode::CONFLICT, "servers.edit.stale")
        }
        Ok(store::TargetUpdate::Busy) => refused(&cx, StatusCode::CONFLICT, "servers.edit.busy"),
        Ok(store::TargetUpdate::NotFound) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("update server failed: {e}");
            internal(cx.locale)
        }
    }
}

/// One shell line that authorizes `public_line` for the login user. The line holds only
/// base64, `-` and the fixed comment, so single quotes are safe.
pub fn authorize_command(public_line: &str) -> String {
    format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '{public_line}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
    )
}

/// The panel's public SSH key with the command that authorizes it on a server. The key
/// pair is created here the first time. The private key is never read into the page.
pub async fn key_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ManageServers, "servers").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let path = st.cfg.ssh_key_path.clone();
    let made = tokio::task::spawn_blocking(move || qalaa_ssh::ensure_panel_key(&path)).await;
    let key = match made {
        Ok(Ok(k)) => k,
        Ok(Err(e)) => {
            tracing::error!("panel ssh key unavailable: {e}");
            return internal(l);
        }
        Err(e) => {
            tracing::error!("panel ssh key task failed: {e}");
            return internal(l);
        }
    };
    if key.generated {
        audit(
            &st,
            who(a),
            actions::SSH_KEY_GENERATE,
            "ssh_key",
            Outcome::Success,
            serde_json::json!({}),
        )
        .await;
    }
    // Rotation is the Owner's: the same role that may restore backups.
    let rotation = if policy::allowed(a.info.role, Action::RestoreBackups) {
        super::key_rotate::section_for(&st, &cx).await
    } else {
        String::new()
    };
    let body = format!(
        "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p><pre dir=\"ltr\"><code>{}</code></pre><p><a href=\"/servers/new\">{}</a></p>{rotation}",
        esc(&t(l, "servers.key_intro")),
        esc(&key.public_line),
        esc(&t(l, "servers.key_command")),
        esc(&authorize_command(&key.public_line)),
        esc(&t(l, "servers.add")),
    );
    page(l, StatusCode::OK, "servers.key_title", &nav(&cx), &body)
}

pub async fn remove_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("server:{id}");
    let a = match authorize(&st, &cx, Action::ManageServers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let server = match store::get_server(&st.pool, id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("server not read: {e}");
            return internal(cx.locale);
        }
    };
    let Some(server) = server else {
        return not_found(cx.locale);
    };
    if let Some(r) = confirm::ask(
        &cx,
        "servers.remove",
        &server.name,
        "confirm.server",
        "/",
        &[],
    ) {
        return r;
    }
    // A refused or failed removal leaves the alerts firing.
    let mut ending = match super::monitor_worker::retire_scoped(&st, id).await {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("monitoring: alerts of the server not ended: {e}");
            return internal(cx.locale);
        }
    };
    match store::remove_server(&mut *ending.tx, id).await {
        Ok(true) => {
            if let Err(e) = ending.commit(&st).await {
                tracing::error!("server removal not committed: {e}");
                return internal(cx.locale);
            }
            audit(
                &st,
                who(a),
                actions::SERVER_REMOVE,
                &resource,
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/")
        }
        Ok(false) => not_found(cx.locale),
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_foreign_key_violation()) =>
        {
            page(
                cx.locale,
                StatusCode::CONFLICT,
                "error.title",
                &nav(&cx),
                &alert(cx.locale, "servers.has_apps"),
            )
        }
        Err(e) => {
            tracing::error!("remove server failed: {e}");
            internal(cx.locale)
        }
    }
}

#[derive(Deserialize)]
pub struct BuilderForm {
    /// `1` marks the server as a builder, anything else removes the mark.
    on: String,
}

/// Marks or unmarks a server as a builder, the one that may run builds.
pub async fn builder_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<BuilderForm>,
) -> Response {
    let resource = format!("server:{id}");
    let a = match authorize(&st, &cx, Action::ManageServers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let on = f.on.trim() == "1";
    match builds::set_builder(&st.pool, id, on).await {
        // False only when the server does not exist.
        Ok(false) => not_found(cx.locale),
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::SERVER_BUILDER,
                &resource,
                Outcome::Success,
                serde_json::json!({ "builder": on }),
            )
            .await;
            redirect("/")
        }
        Err(e) => {
            tracing::error!("set builder failed: {e}");
            internal(cx.locale)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(host: &str, port: &str, user: &str) -> NewServer {
        NewServer {
            name: "prod".into(),
            host: host.into(),
            port: port.into(),
            user: user.into(),
            key_path: "/etc/qalaa/keys/prod".into(),
            save_anyway: String::new(),
            fingerprint: String::new(),
        }
    }

    #[test]
    fn the_fingerprint_cell_is_short_with_the_whole_value_in_the_tooltip() {
        let fp = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
        let cell = fingerprint_cell(fp);
        assert!(cell.contains(&format!("title=\"{fp}\"")));
        assert!(cell.contains(">SHA256:abcdefghijkl\u{2026}</td>"), "{cell}");
        assert!(!cell.contains(&format!(">{fp}<")));
        let tiny = fingerprint_cell("SHA256:old");
        assert!(tiny.contains(">SHA256:old</td>") && !tiny.contains('\u{2026}'));
    }

    #[test]
    fn every_header_cell_has_a_label_and_is_a_column_header() {
        for locale in [Locale::En, Locale::Ar] {
            let h = table_head(locale);
            assert_eq!(h.matches("<th scope=\"col\">").count(), 6);
            assert!(!h.contains("<th scope=\"col\"></th>"), "{h}");
            assert!(h.contains(&esc(&t(locale, "servers.col.actions"))));
        }
    }

    fn existing() -> ServerRecord {
        ServerRecord {
            id: Uuid::new_v4(),
            name: "prod".into(),
            host: "203.0.113.5".into(),
            port: 22,
            ssh_user: "deploy".into(),
            ssh_key_path: "/etc/qalaa/keys/prod".into(),
            host_key_fingerprint: "SHA256:old".into(),
        }
    }

    fn edit(host: &str, port: &str, user: &str) -> EditServer {
        EditServer {
            save_anyway: String::new(),
            host: host.into(),
            port: port.into(),
            user: user.into(),
            fingerprint: "SHA256:new".into(),
        }
    }

    #[test]
    fn an_edit_keeps_the_id_name_and_key_path_and_changes_the_target() {
        let old = existing();
        let rec = edit_record(&old, &edit("198.51.100.9", "2222", "ops")).unwrap();
        assert_eq!(rec.id, old.id);
        assert_eq!(
            (rec.name.as_str(), rec.ssh_key_path.as_str()),
            ("prod", "/etc/qalaa/keys/prod")
        );
        assert_eq!(
            (rec.host.as_str(), rec.port, rec.ssh_user.as_str()),
            ("198.51.100.9", 2222, "ops")
        );
        assert_eq!(rec.host_key_fingerprint, "SHA256:new");
    }

    #[test]
    fn an_edit_uses_the_same_validation_as_add() {
        let old = existing();
        for (h, p, u, key) in [
            ("-oProxyCommand=x", "22", "deploy", "servers.invalid.host"),
            ("a b", "22", "deploy", "servers.invalid.host"),
            ("h", "0", "deploy", "servers.invalid.port"),
            ("h", "70000", "deploy", "servers.invalid.port"),
            ("h", "22", "Root;rm", "servers.invalid.user"),
        ] {
            assert_eq!(
                edit_record(&old, &edit(h, p, u)).err(),
                Some(key),
                "{h} {p} {u}"
            );
        }
    }

    #[test]
    fn a_key_is_pinned_only_if_it_is_the_confirmed_one() {
        assert!(pin_holds(Some("SHA256:abc"), "SHA256:abc"));
        // The key changed between the check and the confirmation, or the probe failed.
        assert!(!pin_holds(Some("SHA256:other"), "SHA256:abc"));
        assert!(!pin_holds(None, "SHA256:abc"));
        // Nothing was confirmed.
        assert!(!pin_holds(Some(""), ""));
        assert!(!pin_holds(Some("abc"), "abc"));
    }

    #[test]
    fn authorize_command_appends_the_line_quoted() {
        let c = authorize_command("ssh-ed25519 AAAA qalaa-panel");
        assert!(c.contains(">> ~/.ssh/authorized_keys"));
        assert!(c.contains("echo 'ssh-ed25519 AAAA qalaa-panel'"));
    }

    #[test]
    fn accepts_a_normal_server() {
        let r = validate(&input("203.0.113.5", "22", "deploy")).unwrap();
        assert_eq!((r.port, r.ssh_user.as_str()), (22, "deploy"));
    }

    #[test]
    fn rejects_bad_host_port_and_user() {
        assert_eq!(
            validate(&input("-oProxyCommand=x", "22", "deploy")).err(),
            Some("servers.invalid.host")
        );
        assert_eq!(
            validate(&input("a b", "22", "deploy")).err(),
            Some("servers.invalid.host")
        );
        assert_eq!(
            validate(&input("h", "0", "deploy")).err(),
            Some("servers.invalid.port")
        );
        assert_eq!(
            validate(&input("h", "70000", "deploy")).err(),
            Some("servers.invalid.port")
        );
        assert_eq!(
            validate(&input("h", "22", "Root;rm")).err(),
            Some("servers.invalid.user")
        );
    }

    #[test]
    fn a_refused_key_and_docker_problems_are_told_apart_from_an_unreachable_server() {
        let conn = |m: &str| failure_status(&RuntimeError::Connection(m.into()));
        let cmd = |m: &str| failure_status(&RuntimeError::Command(m.into()));
        assert!(matches!(
            conn(qalaa_ssh::AUTH_REJECTED),
            Status::KeyRejected
        ));
        assert!(matches!(conn("connection refused"), Status::Unreachable));
        assert!(matches!(
            cmd("exit status 127: sh: docker: not found"),
            Status::DockerMissing
        ));
        assert!(matches!(
            cmd("exit status 1: permission denied while trying to connect to the Docker daemon"),
            Status::DockerDenied
        ));
        assert!(matches!(
            cmd("exit status 1: Cannot connect to the Docker daemon"),
            Status::DockerFailed
        ));
        assert!(matches!(cmd("timed out"), Status::Unreachable));
    }
}
