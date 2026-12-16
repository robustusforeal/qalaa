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
use super::ctx::Ctx;
use super::html::{alert, esc, field, form, hidden, page, redirect, submit};
use super::state::AppState;

const STATUS_TIMEOUT: Duration = Duration::from_secs(10);

enum Status {
    Online(String),
    HostKeyRefused,
    Unreachable,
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
        KeyFiles {
            private_key: PathBuf::from(&rec.ssh_key_path),
            passphrase_file: None,
        },
    )
}

async fn check_status(rec: ServerRecord) -> Status {
    let docker = docker_of(&rec);
    match tokio::time::timeout(STATUS_TIMEOUT, docker.engine_version()).await {
        Ok(Ok(v)) => Status::Online(v),
        Ok(Err(RuntimeError::HostKey(_))) => Status::HostKeyRefused,
        Ok(Err(e)) => {
            tracing::warn!("status check failed for {}: {e}", rec.name);
            Status::Unreachable
        }
        Err(_) => Status::Unreachable,
    }
}

fn status_cell(l: Locale, s: &Status) -> String {
    match s {
        Status::Online(v) => format!("{} ({})", esc(&t(l, "servers.status.online")), esc(v)),
        Status::HostKeyRefused => esc(&t(l, "servers.status.hostkey")),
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
                    submit(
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
                &submit(l, "servers.remove"),
            );
            format!("{toggle}{remove}")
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
        rows.push_str(&format!(
            "<tr><td>{}{badge}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td><a href=\"/servers/{}/containers\">{}</a> <a href=\"/servers/{}/cleanup\">{}</a> <a href=\"/servers/{}/security\">{}</a>{recover} {remove}</td></tr>",
            esc(&rec.name),
            esc(&rec.host),
            rec.port,
            status_cell(l, &status),
            esc(&rec.host_key_fingerprint),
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
    let body = if records.is_empty() {
        format!("<p>{}</p>{add}", esc(&t(l, "servers.empty")))
    } else {
        format!(
            "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th></th></tr></thead><tbody>{rows}</tbody></table>{add}",
            esc(&t(l, "servers.col.name")),
            esc(&t(l, "servers.col.host")),
            esc(&t(l, "servers.col.port")),
            esc(&t(l, "servers.col.status")),
            esc(&t(l, "servers.col.fingerprint")),
        )
    };
    page(l, StatusCode::OK, "servers.title", &nav(&cx), &body)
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
        field(
            l,
            "servers.field.name",
            "name",
            "text",
            g(|n| &n.name),
            "required maxlength=\"100\""
        ),
        field(
            l,
            "servers.field.host",
            "host",
            "text",
            g(|n| &n.host),
            "required maxlength=\"255\" dir=\"ltr\""
        ),
        field(
            l,
            "servers.field.port",
            "port",
            "number",
            if v.is_some() { g(|n| &n.port) } else { "22" },
            "required min=\"1\" max=\"65535\""
        ),
        field(
            l,
            "servers.field.user",
            "user",
            "text",
            g(|n| &n.user),
            "required maxlength=\"64\" dir=\"ltr\""
        ),
        field(
            l,
            "servers.field.key_path",
            "key_path",
            "text",
            if v.is_some() {
                g(|n| &n.key_path)
            } else {
                default_key
            },
            "required maxlength=\"512\" dir=\"ltr\""
        ),
        submit(l, "servers.connect"),
    );
    page(
        l,
        status,
        "servers.add",
        &nav(cx),
        &form("/servers/new", &cx.csrf, &inner),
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
    let l = cx.locale;
    let inner = format!(
        "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p>{}{}{}{}{}{}{}",
        esc(&t(l, "servers.confirm_intro")),
        esc(&fp),
        esc(&t(l, "servers.confirm_warning")),
        hidden("name", &rec.name),
        hidden("host", &rec.host),
        hidden("port", &rec.port.to_string()),
        hidden("user", &rec.ssh_user),
        hidden("key_path", &rec.ssh_key_path),
        hidden("fingerprint", &fp),
        submit(l, "servers.confirm"),
    );
    page(
        l,
        StatusCode::OK,
        "servers.confirm_title",
        &nav(&cx),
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
    let body = format!(
        "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p><pre dir=\"ltr\"><code>{}</code></pre><p><a href=\"/servers/new\">{}</a></p>",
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
    match store::remove_server(&st.pool, id).await {
        Ok(true) => {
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
            fingerprint: String::new(),
        }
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
}
