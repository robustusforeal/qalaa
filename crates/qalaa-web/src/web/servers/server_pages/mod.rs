//! Server list with a live `docker version` status, and the add flow that pins the
//! SSH host key only after the operator has seen and confirmed its fingerprint.

mod rules;
mod view;

use crate::html;
use crate::web::markup::Markup;
pub use rules::validate;
use rules::*;
pub use view::authorize_command;
use view::*;

use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::build::store as builds;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::runtime::{Runtime, RuntimeError};
use qalaa_core::store::{self, ServerRecord};
use qalaa_ssh::{SshDocker, fetch_host_key_fingerprint};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::confirm;
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{
    alert, empty_state, err_if, esc, field_err, form, form_l, hidden, page, redirect, submit,
    submit_danger, submit_quiet,
};
use crate::web::state::AppState;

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

async fn check_status(rec: ServerRecord, docker: SshDocker) -> Status {
    match tokio::time::timeout(STATUS_TIMEOUT, docker.engine_version()).await {
        Ok(Ok(v)) => Status::Online(v),
        Ok(Err(e)) => {
            tracing::warn!("status check failed for {}: {e}", rec.name);
            failure_status(&e)
        }
        Err(_) => Status::Unreachable,
    }
}

#[expect(clippy::too_many_lines, reason = "one page, built top to bottom")]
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
        .map(|r| {
            let docker = st.docker(&r);
            tokio::spawn(check_status(r, docker))
        })
        .collect();
    let mut rows = Markup::default();
    for (rec, task) in records.iter().zip(tasks) {
        let status = task.await.unwrap_or(Status::Unreachable);
        let is_builder = builder_ids.contains(&rec.id);
        let remove = if can_manage {
            let toggle = form(
                &format!("/servers/{}/builder", rec.id),
                &cx.csrf,
                &html!(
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
            html!("{toggle}{remove}", toggle = toggle, remove = remove)
        } else {
            Markup::default()
        };
        let edit = if can_manage {
            html!(
                " <a href=\"/servers/{}/edit\">{}</a>",
                rec.id,
                esc(&t(l, "servers.edit.link"))
            )
        } else {
            Markup::default()
        };
        let badge = if is_builder {
            html!(" ({})", esc(&t(l, "servers.builder_badge")))
        } else {
            Markup::default()
        };
        let recover = if policy::allowed(a.info.role, Action::RestoreBackups) {
            html!(
                " <a href=\"/servers/{}/recover\">{}</a>",
                rec.id,
                esc(&t(l, "recover.open"))
            )
        } else {
            Markup::default()
        };
        let forget = if policy::allowed(a.info.role, Action::ForgetServers) {
            html!(
                " <a href=\"/servers/{}/forget\">{}</a>",
                rec.id,
                esc(&t(l, "servers.forget.link"))
            )
        } else {
            Markup::default()
        };
        rows.push(html!(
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
            esc(&t(l, "servers.security")), badge = badge, recover = recover, edit = edit, forget = forget, remove = remove,
        ));
    }
    let add = if can_manage {
        html!(
            "<p><a href=\"/servers/new\">{}</a></p>",
            esc(&t(l, "servers.add"))
        )
    } else {
        Markup::default()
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
        html!("<p>{}</p>", esc(&t(l, "servers.empty")))
    } else {
        html!(
            "<table>{}<tbody>{rows}</tbody></table>{add}",
            table_head(l),
            rows = rows,
            add = add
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
    #[serde(default)]
    save_anyway: String,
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
        let status = check_status(rec.clone(), st.docker(&rec)).await;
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
        Err(e) => internal(cx.locale, format_args!("add server failed: {e}")),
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

async fn server_or_error(st: &AppState, cx: &Ctx, id: Uuid) -> Result<ServerRecord, Response> {
    match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(
            cx.locale,
            format_args!("server lookup failed: {e}"),
        )),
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
        let status = check_status(rec.clone(), st.docker(&rec)).await;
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
        Err(e) => internal(cx.locale, format_args!("update server failed: {e}")),
    }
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
            return internal(l, format_args!("panel ssh key unavailable: {e}"));
        }
        Err(e) => {
            return internal(l, format_args!("panel ssh key task failed: {e}"));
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
        crate::web::servers::key_rotate::section_for(&st, &cx).await
    } else {
        Markup::default()
    };
    let body = html!(
        "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p><pre dir=\"ltr\"><code>{}</code></pre><p><a href=\"/servers/new\">{}</a></p>{rotation}",
        esc(&t(l, "servers.key_intro")),
        esc(&key.public_line),
        esc(&t(l, "servers.key_command")),
        esc(&authorize_command(&key.public_line)),
        esc(&t(l, "servers.add")),
        rotation = rotation,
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
            return internal(cx.locale, format_args!("server not read: {e}"));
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
    let mut ending = match crate::web::monitoring::monitor_worker::retire_scoped(&st, id).await {
        Ok(e) => e,
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("monitoring: alerts of the server not ended: {e}"),
            );
        }
    };
    match store::remove_server(&mut *ending.tx, id).await {
        Ok(true) => {
            if let Err(e) = ending.commit(&st).await {
                return internal(cx.locale, format_args!("server removal not committed: {e}"));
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
        Err(e) => internal(cx.locale, format_args!("remove server failed: {e}")),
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
        Err(e) => internal(cx.locale, format_args!("set builder failed: {e}")),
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
            assert!(h.contains(&*esc(&t(locale, "servers.col.actions"))));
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
