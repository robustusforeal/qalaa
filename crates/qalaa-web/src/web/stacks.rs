//! Stacks: deploy several services from one pasted compose file, see each service's state
//! and logs, stop, restart and remove the whole stack, and send a domain to one service.
//!
//! The file is checked against an allow-list and re-written by the panel (`qalaa_core::stack`)
//! before it is stored and again before every deploy; the raw text is never sent to a server.
//! A stack is an app row (its sealed env holds the secrets, its domains hang on it) plus a
//! `app_stacks` row. Redeploying runs `docker compose up -d`, which recreates only the
//! services whose configuration changed. The file lives in the panel's database, not on the
//! server, and is handed to compose on its stdin.

use std::collections::HashMap;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, CreateOutcome};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::deploy::AppName;
use qalaa_core::deploy_flow::redact;
use qalaa_core::dns_store;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::proxy_apply;
use qalaa_core::proxy_config::Hostname;
use qalaa_core::proxy_store;
use qalaa_core::role::Role;
use qalaa_core::runtime::Runtime;
use qalaa_core::stack::{self, Refusal};
use qalaa_core::stack_store::{self, NewStack, StackRow, Status};
use qalaa_core::store::{self, ServerRecord};
use qalaa_ssh::{ReadyWait, ServiceState, SshDocker, StackError, StackUp, wait_ready};
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::alerts::{self, FailureAlert, Kind};
use super::common::{audit, authorize, internal, nav, not_found, who};
use super::confirm;
use super::ctx::Ctx;
use super::dns;
use super::html::{
    alert, empty_state, esc, field, form, form_l, page, redirect, submit, submit_danger,
    submit_quiet, textarea,
};
use super::servers::docker_of;
use super::state::AppState;

const LOG_TAIL: u32 = 200;
/// Log lines kept with a failed deploy.
const FAILURE_TAIL: u32 = 40;
const PS_TIMEOUT: Duration = Duration::from_secs(20);
const LOGS_TIMEOUT: Duration = Duration::from_secs(30);
const APPLY_TIMEOUT: Duration = Duration::from_secs(60);

fn status_label(l: Locale, s: Status) -> String {
    let key = match s {
        Status::Created => "stacks.status.created",
        Status::Deploying => "stacks.status.deploying",
        Status::Running => "stacks.status.running",
        Status::Stopped => "stacks.status.stopped",
        Status::Failed => "stacks.status.failed",
    };
    esc(&t(l, key))
}

fn error_page(cx: &Ctx, status: StatusCode, key: &str) -> Response {
    page(
        cx.locale,
        status,
        "stacks.title",
        &nav(cx),
        &format!(
            "{}<p><a href=\"/stacks\">&larr;</a></p>",
            alert(cx.locale, key)
        ),
    )
}

/// The message of a refusal and what it is about, for the page.
fn refusal_alert(l: Locale, r: &Refusal) -> String {
    if r.detail.is_empty() {
        return alert(l, r.key);
    }
    format!(
        "<p role=\"alert\" class=\"err\">{} <span class=\"mono\" dir=\"ltr\">{}</span></p>",
        esc(&t(l, r.key)),
        esc(&r.detail)
    )
}

/// The service names of a stored file, or the alert to show when it no longer passes.
fn services_of(l: Locale, row: &StackRow) -> Result<Vec<String>, String> {
    stack::check(&row.compose, &row.name)
        .map(|c| c.services)
        .map_err(|r| refusal_alert(l, &r))
}

/// For the pages of an app: `Some(answer)` when `id` is a stack, which has its own page.
pub(super) async fn redirect_stack(st: &AppState, l: Locale, id: Uuid) -> Option<Response> {
    match stack_store::is_stack(&st.pool, id).await {
        Ok(false) => None,
        Ok(true) => Some(redirect(&format!("/stacks/{id}"))),
        Err(e) => {
            tracing::error!("stack check failed: {e}");
            Some(internal(l))
        }
    }
}

/// The service and port a new domain of the stack goes to. Errors are i18n keys.
pub(super) fn parse_route(
    row: &StackRow,
    service: &str,
    port: &str,
) -> Result<(String, u16), &'static str> {
    let known = stack::check(&row.compose, &row.name)
        .map(|c| c.services)
        .unwrap_or_default();
    let service = service.trim();
    if !known.iter().any(|s| s == service) {
        return Err("stacks.route.service");
    }
    match port.trim().parse::<u16>() {
        Ok(p) if p > 0 => Ok((service.to_owned(), p)),
        _ => Err("stacks.route.port"),
    }
}

/// The two extra fields of the add-domain form for a stack: which service, and its port.
pub(super) fn route_fields(l: Locale, row: &StackRow, service: &str, port: &str) -> String {
    let port = if port.is_empty() { "80" } else { port };
    let options: String = stack::check(&row.compose, &row.name)
        .map(|c| c.services)
        .unwrap_or_default()
        .iter()
        .map(|s| {
            let chosen = if s == service { " selected" } else { "" };
            format!("<option value=\"{0}\"{chosen}>{0}</option>", esc(s))
        })
        .collect();
    format!(
        "<p><label>{}<br><select name=\"service\" required>{options}</select></label></p>{}",
        esc(&t(l, "stacks.field.service")),
        field(
            l,
            "stacks.field.port",
            "port",
            "number",
            port,
            "required min=\"1\" max=\"65535\""
        ),
    )
}

// ---- list ------------------------------------------------------------------

pub async fn list_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewApps, "stacks").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let list = match stack_store::list(&st.pool).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("list stacks failed: {e}");
            return internal(l);
        }
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageApps);
    let body = if list.is_empty() && can_manage {
        empty_state(
            l,
            "stacks.empty_title",
            "stacks.empty",
            "/stacks/new",
            "stacks.add",
        )
    } else if list.is_empty() {
        format!("<p>{}</p>", esc(&t(l, "stacks.empty")))
    } else {
        let rows: String = list
            .iter()
            .map(|s| {
                format!(
                    "<tr><td><a href=\"/stacks/{}\">{}</a></td><td>{}</td><td>{}</td></tr>",
                    s.id,
                    esc(&s.name),
                    esc(&s.server_name),
                    status_label(l, s.status),
                )
            })
            .collect();
        let add = if can_manage {
            format!(
                "<p><a href=\"/stacks/new\">{}</a></p>",
                esc(&t(l, "stacks.add"))
            )
        } else {
            String::new()
        };
        format!(
            "<p>{}</p><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>{add}",
            esc(&t(l, "stacks.intro")),
            esc(&t(l, "apps.col.name")),
            esc(&t(l, "apps.col.server")),
            esc(&t(l, "apps.col.status")),
        )
    };
    page(l, StatusCode::OK, "stacks.title", &nav(&cx), &body)
}

// ---- create ----------------------------------------------------------------

#[derive(Deserialize)]
pub struct NewForm {
    name: String,
    server: String,
    compose: String,
}

enum Problem {
    Key(&'static str),
    Refused(Refusal),
}

fn new_form(
    cx: &Ctx,
    status: StatusCode,
    servers: &[ServerRecord],
    problem: Option<&Problem>,
    v: Option<&NewForm>,
) -> Response {
    let l = cx.locale;
    let chosen = v.map_or("", |f| f.server.as_str());
    let options: String = servers
        .iter()
        .map(|s| {
            let sel = if s.id.to_string() == chosen {
                " selected"
            } else {
                ""
            };
            format!("<option value=\"{}\"{sel}>{}</option>", s.id, esc(&s.name))
        })
        .collect();
    let shown = match problem {
        Some(Problem::Key(k)) => alert(l, k),
        Some(Problem::Refused(r)) => refusal_alert(l, r),
        None => String::new(),
    };
    let inner = format!(
        "<p>{}</p>{shown}<p><label>{}<br><select name=\"server\" required>{options}</select></label></p>{}{}{}",
        esc(&t(l, "stacks.add_intro")),
        esc(&t(l, "apps.field.server")),
        field(
            l,
            "apps.field.name",
            "name",
            "text",
            v.map_or("", |f| f.name.as_str()),
            "required maxlength=\"40\" dir=\"ltr\""
        ),
        textarea(
            l,
            "stacks.field.compose",
            "compose",
            v.map_or("", |f| f.compose.as_str()),
            "required rows=\"18\" dir=\"ltr\" spellcheck=\"false\" autocomplete=\"off\""
        ),
        submit(l, "stacks.create"),
    );
    page(
        l,
        status,
        "stacks.add",
        &nav(cx),
        &format!(
            "{}{}",
            form_l(l, "/stacks/new", &cx.csrf, &inner),
            rules_note(l)
        ),
    )
}

/// What a file may and may not hold, under every form that takes one.
fn rules_note(l: Locale) -> String {
    format!("<p>{}</p>", esc(&t(l, "stacks.compose_hint")))
}

pub async fn new_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, "stacks").await {
        return r;
    }
    match store::list_server_records(&st.pool).await {
        Ok(s) if s.is_empty() => error_page(&cx, StatusCode::OK, "apps.no_servers"),
        Ok(s) => new_form(&cx, StatusCode::OK, &s, None, None),
        Err(e) => {
            tracing::error!("list servers failed: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn new_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<NewForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, "stacks").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let servers = match store::list_server_records(&st.pool).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("list servers failed: {e}");
            return internal(cx.locale);
        }
    };
    let again = |status, p: Problem| new_form(&cx, status, &servers, Some(&p), Some(&f));
    let name = match AppName::parse(f.name.trim()) {
        Ok(n) => n,
        Err(k) => return again(StatusCode::UNPROCESSABLE_ENTITY, Problem::Key(k)),
    };
    let Some(server) = Uuid::parse_str(f.server.trim())
        .ok()
        .and_then(|id| servers.iter().find(|s| s.id == id))
    else {
        return again(
            StatusCode::UNPROCESSABLE_ENTITY,
            Problem::Key("apps.invalid.server"),
        );
    };
    let checked = match stack::check(&f.compose, name.as_str()) {
        Ok(c) => c,
        Err(r) => return again(StatusCode::UNPROCESSABLE_ENTITY, Problem::Refused(r)),
    };
    let id = Uuid::new_v4();
    let Ok(sealed) = apps::seal_env(&st.vault, id, &[]) else {
        tracing::error!("sealing the stack env failed");
        return internal(cx.locale);
    };
    let outcome = stack_store::create(
        &st.pool,
        &NewStack {
            id,
            name: name.as_str(),
            server_id: server.id,
            env_enc: &sealed,
            compose: &checked.yaml,
        },
    )
    .await;
    match outcome {
        Ok(CreateOutcome::Created) => {}
        Ok(CreateOutcome::DuplicateName) => {
            return again(
                StatusCode::CONFLICT,
                Problem::Key("stacks.invalid.duplicate"),
            );
        }
        Ok(CreateOutcome::NoServer) => {
            return again(
                StatusCode::UNPROCESSABLE_ENTITY,
                Problem::Key("apps.invalid.server"),
            );
        }
        Err(e) => {
            tracing::error!("create stack failed: {e}");
            return internal(cx.locale);
        }
    }
    // Names only: the file holds no secret, but the audit log never needs its text.
    audit(
        &st,
        who(a),
        actions::STACK_CREATE,
        &format!("stack:{id}"),
        Outcome::Success,
        serde_json::json!({
            "name": name.as_str(), "server": server.id, "services": checked.services,
        }),
    )
    .await;
    redirect(&format!("/stacks/{id}"))
}

// ---- detail ----------------------------------------------------------------

async fn load(st: &AppState, cx: &Ctx, id: Uuid) -> Result<StackRow, Response> {
    match stack_store::get(&st.pool, id).await {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => {
            tracing::error!("get stack failed: {e}");
            Err(internal(cx.locale))
        }
    }
}

async fn server_of(st: &AppState, cx: &Ctx, row: &StackRow) -> Result<ServerRecord, Response> {
    match store::get_server(&st.pool, row.server_id).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => {
            tracing::error!("get server failed: {e}");
            Err(internal(cx.locale))
        }
    }
}

fn action_form(cx: &Ctx, id: Uuid, verb: &str, key: &str, danger: bool) -> String {
    let l = cx.locale;
    let button = if danger {
        submit_danger(l, key)
    } else {
        submit_quiet(l, key)
    };
    form(&format!("/stacks/{id}/{verb}"), &cx.csrf, &button)
}

fn services_table(
    cx: &Ctx,
    row: &StackRow,
    names: &[String],
    live: Option<&[ServiceState]>,
    can_logs: bool,
) -> String {
    let l = cx.locale;
    let rows: String = names
        .iter()
        .map(|n| {
            let s = live.and_then(|v| v.iter().find(|s| &s.service == n));
            let (state, text) = s.map_or_else(
                || ("-".to_owned(), String::new()),
                |s| (esc(&s.state), esc(&s.status)),
            );
            let logs = if can_logs {
                format!(
                    "<a href=\"/stacks/{}/logs/{}\">{}</a>",
                    row.id,
                    esc(n),
                    esc(&t(l, "stacks.logs.link"))
                )
            } else {
                String::new()
            };
            format!(
                "<tr><td class=\"mono\">{}</td><td>{state}</td><td>{text}</td><td>{logs}</td></tr>",
                esc(n)
            )
        })
        .collect();
    format!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "stacks.col.service")),
        esc(&t(l, "stacks.col.state")),
        esc(&t(l, "apps.col.status")),
    )
}

/// Which domain goes to which service, with the port.
async fn routes_table(st: &AppState, l: Locale, id: Uuid) -> String {
    let (routes, domains) = match tokio::try_join!(
        stack_store::routes(&st.pool, id),
        proxy_store::list_domains(&st.pool, id)
    ) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("list stack routes failed: {e}");
            return alert(l, "error.internal");
        }
    };
    let rows: String = routes
        .iter()
        .filter_map(|(did, service, port)| {
            let d = domains.iter().find(|d| d.id == *did)?;
            Some(format!(
                "<tr><td class=\"mono\" dir=\"ltr\">{}</td><td class=\"mono\" dir=\"ltr\">{}:{port}</td></tr>",
                esc(&d.hostname),
                esc(service)
            ))
        })
        .collect();
    if rows.is_empty() {
        return String::new();
    }
    format!(
        "<h2>{}</h2><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "stacks.routes.title")),
        esc(&t(l, "domains.field.host")),
        esc(&t(l, "stacks.field.service")),
    )
}

pub async fn detail_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewApps, &format!("stack:{id}")).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let row = match load(&st, &cx, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let server = match server_of(&st, &cx, &row).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found(l),
        Err(e) => {
            tracing::error!("get app failed: {e}");
            return internal(l);
        }
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageApps);
    let can_logs = policy::allowed(a.info.role, Action::ViewLogs);

    let names = match services_of(l, &row) {
        Ok(n) => n,
        Err(alert_html) => {
            return page(l, StatusCode::OK, "stacks.title", &nav(&cx), &alert_html);
        }
    };
    let live = if row.status == Status::Created {
        None
    } else {
        match tokio::time::timeout(
            PS_TIMEOUT,
            docker_of(&server).stack_ps(&stack::project_name(&row.name)),
        )
        .await
        {
            Ok(Ok(v)) => Some(v),
            _ => None,
        }
    };
    let note = if row.status != Status::Created && live.is_none() {
        format!("<p>{}</p>", esc(&t(l, "stacks.status_unavailable")))
    } else {
        String::new()
    };

    let mut status = status_label(l, row.status);
    if let Some(code) = row.error_code.as_deref() {
        let key = match code {
            "no_compose" => "stacks.code.no_compose",
            "interrupted" => "stacks.code.interrupted",
            "unhealthy" => "stacks.code.unhealthy",
            _ => "stacks.code.failed",
        };
        status.push_str(&format!("<br>{}", esc(&t(l, key))));
        // The captured output can name paths and images: managers only.
        if can_manage && let Some(detail) = row.error.as_deref().filter(|s| !s.is_empty()) {
            status.push_str(&format!(
                "<details><summary>{}</summary><pre class=\"mono\" dir=\"ltr\">{}</pre></details>",
                esc(&t(l, "deploy.logs")),
                esc(detail)
            ));
        }
    }
    let versions = if can_manage {
        versions_block(&st, l, id).await
    } else {
        String::new()
    };
    let actions_html = if can_manage {
        format!(
            "{}{}{}<p><a href=\"/stacks/{id}/edit\">{}</a> | <a href=\"/stacks/{id}/delete\">{}</a></p>",
            action_form(&cx, id, "deploy", "stacks.deploy", false),
            action_form(&cx, id, "restart", "stacks.restart", false),
            action_form(&cx, id, "stop", "stacks.stop", true),
            esc(&t(l, "stacks.edit")),
            esc(&t(l, "stacks.delete")),
        ) + &versions
    } else {
        String::new()
    };
    let info = format!(
        "<table><tr><th scope=\"row\">{}</th><td>{}</td></tr><tr><th scope=\"row\">{}</th><td>{status}</td></tr></table><p>{}</p>",
        esc(&t(l, "apps.col.server")),
        esc(&server.name),
        esc(&t(l, "apps.col.status")),
        esc(&t(l, "stacks.after_change_note")),
    );
    let services = services_table(&cx, &row, &names, live.as_deref(), can_logs);
    let file = format!(
        "<details><summary>{}</summary><pre class=\"mono\" dir=\"ltr\">{}</pre></details>",
        esc(&t(l, "stacks.compose.title")),
        esc(&row.compose)
    );
    let routes = routes_table(&st, l, id).await;
    let secrets = super::secrets::section(&st, &cx, &app, can_manage).await;
    let domains = super::domains::section(&st, &cx, &app, can_manage).await;
    let body = format!(
        "<h2>{}</h2>{info}{actions_html}<h2>{}</h2>{note}{services}{file}{routes}{secrets}{domains}",
        esc(&row.name),
        esc(&t(l, "stacks.services")),
    );
    page(l, StatusCode::OK, "stacks.title", &nav(&cx), &body)
}

// ---- edit ------------------------------------------------------------------

#[derive(Deserialize)]
pub struct EditForm {
    compose: String,
}

fn edit_page(
    cx: &Ctx,
    row: &StackRow,
    status: StatusCode,
    text: &str,
    refusal: Option<&Refusal>,
) -> Response {
    let l = cx.locale;
    let inner = format!(
        "{}{}{}",
        refusal.map(|r| refusal_alert(l, r)).unwrap_or_default(),
        textarea(
            l,
            "stacks.field.compose",
            "compose",
            text,
            "required rows=\"18\" dir=\"ltr\" spellcheck=\"false\" autocomplete=\"off\""
        ),
        submit(l, "stacks.save"),
    );
    let body = format!(
        "<h2>{}</h2>{}{}<p><a href=\"/stacks/{}\">&larr;</a></p>",
        esc(&row.name),
        form_l(l, &format!("/stacks/{}/edit", row.id), &cx.csrf, &inner),
        rules_note(l),
        row.id
    );
    page(l, status, "stacks.edit", &nav(cx), &body)
}

#[derive(Deserialize)]
pub struct EditQuery {
    /// An earlier deployed file to start the editor from.
    version: Option<i64>,
}

/// Links that open an earlier deployed file in the editor.
async fn versions_block(st: &AppState, l: Locale, id: Uuid) -> String {
    let kept = match stack_store::versions(&st.pool, id).await {
        Ok(v) if v.is_empty() => return String::new(),
        Ok(v) => v,
        Err(e) => {
            tracing::error!("list stack versions failed: {e}");
            return alert(l, "error.internal");
        }
    };
    let items: String = kept
        .iter()
        .map(|(v, at)| {
            format!(
                "<li><span class=\"mono\" dir=\"ltr\">{}</span> <a href=\"/stacks/{id}/edit?version={v}\">{}</a></li>",
                esc(at),
                esc(&t(l, "stacks.versions.restore")),
            )
        })
        .collect();
    format!("<h3>{}</h3><ul>{items}</ul>", esc(&t(l, "stacks.versions")))
}

pub async fn edit_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Query(q): Query<EditQuery>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, &format!("stack:{id}")).await {
        return r;
    }
    let row = match load(&st, &cx, id).await {
        Ok(row) => row,
        Err(r) => return r,
    };
    let text = match q.version {
        None => row.compose.clone(),
        Some(v) => match stack_store::version(&st.pool, id, v).await {
            Ok(Some(text)) => text,
            Ok(None) => return not_found(cx.locale),
            Err(e) => {
                tracing::error!("read stack version failed: {e}");
                return internal(cx.locale);
            }
        },
    };
    edit_page(&cx, &row, StatusCode::OK, &text, None)
}

pub async fn edit_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<EditForm>,
) -> Response {
    let resource = format!("stack:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let row = match load(&st, &cx, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let checked = match stack::check(&f.compose, &row.name) {
        Ok(c) => c,
        Err(r) => {
            return edit_page(
                &cx,
                &row,
                StatusCode::UNPROCESSABLE_ENTITY,
                &f.compose,
                Some(&r),
            );
        }
    };
    match stack_store::set_compose(&st.pool, id, &checked.yaml).await {
        Ok(true) => {}
        Ok(false) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("save stack failed: {e}");
            return internal(cx.locale);
        }
    }
    audit(
        &st,
        who(a),
        actions::STACK_UPDATE,
        &resource,
        Outcome::Success,
        serde_json::json!({ "name": row.name, "services": checked.services }),
    )
    .await;
    redirect(&format!("/stacks/{id}"))
}

// ---- deploy ----------------------------------------------------------------

struct Job {
    id: Uuid,
    name: String,
    server: ServerRecord,
    compose: String,
    /// The stored file it was rendered from, kept if the deploy succeeds.
    source: String,
    env: Vec<(String, String)>,
    actor: Option<(Uuid, qalaa_core::role::Role)>,
}

/// Regenerates and applies the proxy config of the server, for a stack whose state changed
/// the routes. Logged and audited; a failure here does not undo the stack's own result.
async fn apply_proxy(
    st: &AppState,
    server: &ServerRecord,
    actor: Option<(Uuid, qalaa_core::role::Role)>,
    id: Uuid,
) {
    match stack_store::routes(&st.pool, id).await {
        Ok(r) if r.is_empty() => return,
        Ok(_) => {}
        Err(e) => {
            tracing::error!("stack {id}: routes not read: {e}");
            return;
        }
    }
    let _one_at_a_time = st.proxy_locks.lock(server.id).await;
    let done = tokio::time::timeout(
        APPLY_TIMEOUT,
        proxy_apply::apply(&st.pool, &docker_of(server), server.id, &HashMap::new()),
    )
    .await;
    let (outcome, detail) = match &done {
        Ok(Ok(_)) => (Outcome::Success, "applied".to_owned()),
        Ok(Err(e)) => (Outcome::Failure, e.to_string()),
        Err(_) => (Outcome::Failure, "timed out".to_owned()),
    };
    audit(
        st,
        actor,
        actions::PROXY_APPLY,
        &format!("stack:{id}"),
        outcome,
        serde_json::json!({ "server": server.id, "result": detail }),
    )
    .await;
}

/// The name of a service that did not come up, with the end of its log, secrets removed.
async fn service_failure(docker: &SshDocker, job: &Job, service: &str) -> String {
    let container = stack::container_name(&job.name, service);
    match tokio::time::timeout(LOGS_TIMEOUT, docker.logs(&container, FAILURE_TAIL)).await {
        Ok(Ok(log)) => format!("{service}\n{}", redact(&log, &job.env)),
        _ => service.to_owned(),
    }
}

async fn run_deploy(st: AppState, job: Job) {
    let docker = docker_of(&job.server);
    let project = stack::project_name(&job.name);
    let res = docker
        .stack_up(&StackUp {
            project: &project,
            compose: &job.compose,
            env: &job.env,
        })
        .await;
    let (status, code, detail) = match res {
        // `up` returns once the containers exist: see that they stay up.
        Ok(()) => match wait_ready(ReadyWait::default(), || docker.stack_ps(&project)).await {
            Ok(()) => (Status::Running, None, None),
            Err(service) => {
                let detail = match service {
                    Some(s) => Some(service_failure(&docker, &job, &s).await),
                    None => None,
                };
                (Status::Failed, Some("unhealthy"), detail)
            }
        },
        Err(StackError::NoCompose) => (Status::Failed, Some("no_compose"), None),
        Err(StackError::Failed(e)) => (
            Status::Failed,
            Some("failed"),
            Some(redact(&e.to_string(), &job.env)),
        ),
    };
    if let Err(e) = stack_store::set_status(&st.pool, job.id, status, code, detail.as_deref()).await
    {
        tracing::error!("stack {} status not recorded: {e}", job.id);
    }
    if status == Status::Running
        && let Err(e) = stack_store::keep_version(&st.pool, job.id, &job.source).await
    {
        tracing::error!("stack {} file not kept: {e}", job.id);
    }
    apply_proxy(&st, &job.server, job.actor, job.id).await;
    audit(
        &st,
        job.actor,
        actions::STACK_DEPLOY_FINISH,
        &format!("stack:{}", job.id),
        if status == Status::Running {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({ "code": code }),
    )
    .await;
    if status == Status::Failed {
        alerts::spawn_failure(
            &st,
            FailureAlert {
                kind: Kind::StackDeploy,
                app_id: job.id,
                app: job.name.clone(),
                server: job.server.name.clone(),
                digest: "-".to_owned(),
                code: code.unwrap_or("unknown").to_owned(),
                // The first line only: a kept log tail stays on the stack page.
                error: detail
                    .as_deref()
                    .and_then(|d| d.lines().next())
                    .unwrap_or_default()
                    .to_owned(),
            },
            job.env.clone(),
        );
    }
}

pub async fn deploy_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("stack:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let row = match load(&st, &cx, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let server = match server_of(&st, &cx, &row).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found(l),
        Err(e) => {
            tracing::error!("get app failed: {e}");
            return internal(l);
        }
    };
    let env = match apps::open_env(&st.vault, id, &app.env_enc) {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("cannot open the env of stack {id}: {e}");
            return internal(l);
        }
    };
    let routed = match stack_store::routed_services(&st.pool, id).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("list stack routes failed: {e}");
            return internal(l);
        }
    };
    // The file is checked again here: what is stored is never trusted on its own.
    let compose = match stack::render(&row.compose, &row.name, &routed) {
        Ok(c) => c,
        Err(r) => {
            return page(
                l,
                StatusCode::UNPROCESSABLE_ENTITY,
                "stacks.title",
                &nav(&cx),
                &format!(
                    "{}<p><a href=\"/stacks/{id}\">&larr;</a></p>",
                    refusal_alert(l, &r)
                ),
            );
        }
    };
    let missing: Vec<String> = stack::required_vars(&compose)
        .into_iter()
        .filter(|n| !env.iter().any(|(k, _)| k == n))
        .collect();
    if !missing.is_empty() {
        return page(
            l,
            StatusCode::UNPROCESSABLE_ENTITY,
            "stacks.title",
            &nav(&cx),
            &format!(
                "<p role=\"alert\" class=\"err\">{} <span class=\"mono\" dir=\"ltr\">{}</span></p><p><a href=\"/stacks/{id}\">&larr;</a></p>",
                esc(&t(l, "stacks.missing_secrets")),
                esc(&missing.join(", "))
            ),
        );
    }
    match stack_store::begin_deploy(&st.pool, id).await {
        Ok(true) => {}
        Ok(false) => return error_page(&cx, StatusCode::CONFLICT, "stacks.busy"),
        Err(e) => {
            tracing::error!("begin stack deploy failed: {e}");
            return internal(l);
        }
    }
    let names: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
    audit(
        &st,
        who(a),
        actions::STACK_DEPLOY,
        &resource,
        Outcome::Success,
        serde_json::json!({ "name": row.name, "server": server.id, "secrets": names }),
    )
    .await;
    let job = Job {
        id,
        name: row.name.clone(),
        server,
        compose,
        source: row.compose.clone(),
        env,
        actor: who(a),
    };
    let st2 = st.clone();
    tokio::spawn(async move { run_deploy(st2, job).await });
    redirect(&format!("/stacks/{id}"))
}

// ---- stop and restart ------------------------------------------------------

async fn stop_or_restart(
    st: AppState,
    cx: Ctx,
    id: Uuid,
    verb: &'static str,
    action: &'static str,
    after: Status,
) -> Response {
    let resource = format!("stack:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let row = match load(&st, &cx, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if row.status == Status::Deploying {
        return error_page(&cx, StatusCode::CONFLICT, "stacks.busy");
    }
    let server = match server_of(&st, &cx, &row).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if verb == "stop" {
        let back = format!("/stacks/{id}");
        if let Some(r) = confirm::ask(&cx, "stacks.stop", &row.name, "confirm.stack", &back, &[]) {
            return r;
        }
    }
    let done = docker_of(&server)
        .stack_action(&stack::project_name(&row.name), verb)
        .await;
    audit(
        &st,
        who(a),
        action,
        &resource,
        if done.is_ok() {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({ "name": row.name }),
    )
    .await;
    match done {
        Ok(()) => {
            if let Err(e) = stack_store::set_status(&st.pool, id, after, None, None).await {
                tracing::error!("stack {id} status not recorded: {e}");
            }
            apply_proxy(&st, &server, who(a), id).await;
            redirect(&format!("/stacks/{id}"))
        }
        Err(e) => {
            tracing::error!("stack {id} {verb} failed: {e}");
            error_page(&cx, StatusCode::BAD_GATEWAY, "stacks.action_failed")
        }
    }
}

pub async fn stop_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    stop_or_restart(st, cx, id, "stop", actions::STACK_STOP, Status::Stopped).await
}

pub async fn restart_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    stop_or_restart(
        st,
        cx,
        id,
        "restart",
        actions::STACK_RESTART,
        Status::Running,
    )
    .await
}

// ---- logs ------------------------------------------------------------------

pub async fn logs_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, service)): Path<(Uuid, String)>,
) -> Response {
    let resource = format!("stack:{id}");
    // Logs can hold secrets the service printed, so this is for Owner and Admin only.
    let a = match authorize(&st, &cx, Action::ViewLogs, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let row = match load(&st, &cx, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if !services_of(l, &row).is_ok_and(|n| n.contains(&service)) {
        return not_found(l);
    }
    let server = match server_of(&st, &cx, &row).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let container = stack::container_name(&row.name, &service);
    let got =
        tokio::time::timeout(LOGS_TIMEOUT, docker_of(&server).logs(&container, LOG_TAIL)).await;
    audit(
        &st,
        who(a),
        actions::LOGS_VIEW,
        &resource,
        Outcome::Success,
        serde_json::json!({ "service": service }),
    )
    .await;
    let inner = match got {
        Ok(Ok(text)) => format!("<pre class=\"mono\" dir=\"ltr\">{}</pre>", esc(&text)),
        _ => alert(l, "stacks.logs.unavailable"),
    };
    let body = format!(
        "<h2>{} / {}</h2>{inner}<p><a href=\"/stacks/{id}\">&larr;</a></p>",
        esc(&row.name),
        esc(&service)
    );
    page(l, StatusCode::OK, "stacks.title", &nav(&cx), &body)
}

// ---- delete ----------------------------------------------------------------

#[derive(Deserialize)]
pub struct DeleteForm {
    confirm: String,
    #[serde(default)]
    remove_volumes: Option<String>,
    #[serde(default)]
    remove_records: Option<String>,
    #[serde(default)]
    drop_backups: Option<String>,
}

type DnsRecords = Result<Vec<(Uuid, String, dns_store::Created)>, sqlx::Error>;

/// The DNS records the panel created for this stack's domains. A limited user is not
/// offered DNS, as on the domains page.
async fn dns_records(st: &AppState, cx: &Ctx, id: Uuid) -> DnsRecords {
    if cx
        .session
        .as_ref()
        .is_none_or(|a| a.info.scope.is_limited())
    {
        return Ok(Vec::new());
    }
    dns_store::records_of(&st.pool, id)
        .await
        .inspect_err(|e| tracing::error!("reading the stack's dns records failed: {e}"))
}

async fn delete_page(
    st: &AppState,
    cx: &Ctx,
    row: &StackRow,
    status: StatusCode,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let mut body = error_key.map(|k| alert(l, k)).unwrap_or_default();
    body.push_str(&format!(
        "<p>{}: <strong class=\"mono\">{}</strong></p><p role=\"alert\" class=\"err\">{}</p><p>{}</p>",
        esc(&t(l, "stacks.delete.title")),
        esc(&row.name),
        esc(&t(l, "stacks.delete.warning")),
        esc(&t(l, "stacks.delete.keep_volumes")),
    ));
    let records = match dns_records(st, cx, row.id).await {
        Ok(r) if r.is_empty() => String::new(),
        Ok(r) => {
            let hosts: String = r
                .iter()
                .map(|(_, host, _)| format!("<li class=\"mono\" dir=\"ltr\">{}</li>", esc(host)))
                .collect();
            format!(
                "<p>{}</p><ul>{hosts}</ul><p><label><input type=\"checkbox\" name=\"remove_records\" value=\"yes\"> {}</label></p>",
                esc(&t(l, "stacks.delete.records")),
                esc(&t(l, "stacks.delete.remove_records")),
            )
        }
        Err(_) => alert(l, "error.internal"),
    };
    let inner = format!(
        "{}<p><label><input type=\"checkbox\" name=\"remove_volumes\" value=\"yes\"> {}</label></p>{records}{}{}",
        field(
            l,
            "stacks.delete.confirm_label",
            "confirm",
            "text",
            "",
            "required maxlength=\"40\" autocomplete=\"off\" dir=\"ltr\""
        ),
        esc(&t(l, "stacks.delete.remove_volumes")),
        super::backups::lost_backups(&st.pool, l, row.id).await,
        submit_danger(l, "stacks.delete.submit"),
    );
    body.push_str(&form_l(
        l,
        &format!("/stacks/{}/delete", row.id),
        &cx.csrf,
        &inner,
    ));
    body.push_str(&format!("<p><a href=\"/stacks/{}\">&larr;</a></p>", row.id));
    page(l, status, "stacks.title", &nav(cx), &body)
}

pub async fn delete_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, &format!("stack:{id}")).await {
        return r;
    }
    match load(&st, &cx, id).await {
        Ok(row) => delete_page(&st, &cx, &row, StatusCode::OK, None).await,
        Err(r) => r,
    }
}

pub async fn delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<DeleteForm>,
) -> Response {
    let resource = format!("stack:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let row = match load(&st, &cx, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    if f.confirm.trim() != row.name {
        return delete_page(
            &st,
            &cx,
            &row,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("stacks.delete.mismatch"),
        )
        .await;
    }
    if row.status == Status::Deploying {
        return delete_page(&st, &cx, &row, StatusCode::CONFLICT, Some("stacks.busy")).await;
    }
    let server = match server_of(&st, &cx, &row).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let remove_volumes = f.remove_volumes.is_some();
    let detail = serde_json::json!({ "name": row.name, "volumes_removed": remove_volumes });
    let checked = match stack::check(&row.compose, &row.name) {
        Ok(c) => c,
        Err(r) => {
            tracing::error!("stored file of stack {id} no longer passes: {}", r.detail);
            return internal(cx.locale);
        }
    };
    let gone = docker_of(&server)
        .stack_down(
            &stack::project_name(&row.name),
            &checked.yaml,
            remove_volumes,
        )
        .await;
    if let Err(e) = gone {
        tracing::error!("stack {id} not removed from its server: {e}");
        audit(
            &st,
            who(a),
            actions::STACK_REMOVE,
            &resource,
            Outcome::Failure,
            detail,
        )
        .await;
        return delete_page(
            &st,
            &cx,
            &row,
            StatusCode::BAD_GATEWAY,
            Some("stacks.delete.failed"),
        )
        .await;
    }
    // Read before the domains, and the memory of their records, go with the row.
    let records = dns_records(&st, &cx, id).await;
    let mut ending = match super::monitor_worker::retire_scoped(&st, id).await {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("monitoring: alerts not ended before a delete: {e}");
            return internal(cx.locale);
        }
    };
    if f.drop_backups.is_none()
        && let Err(e) = qalaa_core::backups::keep_records(&mut *ending.tx, id).await
    {
        tracing::error!("backup records not kept, so the stack was not deleted: {e}");
        return internal(cx.locale);
    }
    match stack_store::delete(&mut *ending.tx, id).await {
        Ok(_) => {
            if let Err(e) = ending.commit(&st).await {
                tracing::error!("delete not committed: {e}");
                return internal(cx.locale);
            }
            audit(
                &st,
                who(a),
                actions::STACK_REMOVE,
                &resource,
                Outcome::Success,
                detail,
            )
            .await;
            // The routes went with the row. The proxy is told, so it stops sending traffic.
            let _one_at_a_time = st.proxy_locks.lock(server.id).await;
            let _ = tokio::time::timeout(
                APPLY_TIMEOUT,
                proxy_apply::apply(&st.pool, &docker_of(&server), server.id, &HashMap::new()),
            )
            .await;
            let delete = f.remove_records.is_some();
            after_delete(&st, &cx, who(a), &server, id, records, delete).await
        }
        Err(e) => {
            tracing::error!("delete stack row failed: {e}");
            audit(
                &st,
                who(a),
                actions::STACK_REMOVE,
                &resource,
                Outcome::Failure,
                detail,
            )
            .await;
            internal(cx.locale)
        }
    }
}

/// Deletes the records when asked to, or names them for removal by hand.
async fn after_delete(
    st: &AppState,
    cx: &Ctx,
    actor: Option<(Uuid, Role)>,
    server: &ServerRecord,
    stack: Uuid,
    records: DnsRecords,
    delete: bool,
) -> Response {
    let l = cx.locale;
    let mut body = match &records {
        Ok(r) if r.is_empty() => return redirect("/stacks"),
        Ok(_) => String::new(),
        Err(_) => alert(l, "dns.delete_manually"),
    };
    for (domain, host, created) in records.unwrap_or_default() {
        body.push_str(&format!(
            "<h2 class=\"mono\" dir=\"ltr\">{}</h2>",
            esc(&host)
        ));
        match Hostname::parse(&host) {
            Ok(host) if delete => {
                let ask = dns::Ask {
                    app: stack,
                    domain,
                    host: &host,
                    server_host: &server.host,
                };
                body.push_str(&dns::on_remove(st, cx, actor, &ask, &created).await);
            }
            _ => body.push_str(&format!("<p>{}</p>", esc(&t(l, "dns.delete_manually")))),
        }
    }
    body.push_str("<p><a href=\"/stacks\">&larr;</a></p>");
    page(l, StatusCode::OK, "stacks.title", &nav(cx), &body)
}
