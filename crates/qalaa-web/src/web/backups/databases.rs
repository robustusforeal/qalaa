//! Managed databases: create Postgres, MySQL or Redis in one click, list them with a
//! masked connection string, add a backup schedule, delete with a typed name.
//!
//! A database is an app row plus a container on the shared network with a named volume
//! and no published port. The generated password is sealed like any app secret and is
//! shown once, on the page that answers the create form. Nothing else ever prints it.

use crate::html;
use crate::web::markup::Markup;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::token::new_token;
use qalaa_core::backup::records::{self as backups, TargetInput, validate_target};
use qalaa_core::database::store::{
    self as store_db, CreateOutcome, DatabaseRow, NewDatabase, Status,
};
use qalaa_core::database::{self, Engine};
use qalaa_core::deploy::flow::redact;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::proxy::store as proxy_store;
use qalaa_core::runtime::Runtime;
use qalaa_core::store::{self, ServerRecord};
use qalaa_ssh::{DbRun, SshDocker, StartError};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::backups::backup_pages::lost_backups;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::html::{
    alert, empty_state, err_if, esc, field, field_err, form, form_l, page, redirect, submit,
    submit_danger,
};
use crate::web::state::AppState;
use qalaa_core::backup::records::keep_records;
use qalaa_core::clock::now_secs;

/// How long creation waits for the engine to accept connections.
const READY_ATTEMPTS: u32 = 45;
const READY_INTERVAL: Duration = Duration::from_secs(2);

fn engine_label(l: Locale, e: Engine) -> Markup {
    esc(&t(l, &format!("databases.engine.{}", e.as_str())))
}

fn error_page(cx: &Ctx, status: StatusCode, key: &str) -> Response {
    page(
        cx.locale,
        status,
        "databases.title",
        &nav(cx),
        &html!(
            "{}<p><a href=\"/databases\">&larr;</a></p>",
            alert(cx.locale, key)
        ),
    )
}

// ---- list ------------------------------------------------------------------

pub async fn list_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewApps, "databases").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let list = match store_db::list(&st.pool).await {
        Ok(v) => v,
        Err(e) => {
            return internal(l, format_args!("list databases failed: {e}"));
        }
    };
    let role = a.info.role;
    let can_manage = policy::allowed(role, Action::ManageApps);
    let can_backup = policy::allowed(role, Action::ManageBackups);
    let add = if can_manage {
        html!(
            "<p><a href=\"/databases/new\">{}</a></p>",
            esc(&t(l, "databases.add"))
        )
    } else {
        Markup::default()
    };
    let rows: Markup = list
        .iter()
        .map(|d| row(&cx, d, can_manage, can_backup))
        .collect::<Markup>();
    let body = if list.is_empty() && can_manage {
        empty_state(
            l,
            "databases.empty_title",
            "databases.empty",
            "/databases/new",
            "databases.add",
        )
    } else if list.is_empty() {
        html!("<p>{}</p>", esc(&t(l, "databases.empty")))
    } else {
        html!(
            "<p>{}</p><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th>\
             <th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>{add}",
            esc(&t(l, "databases.intro")),
            esc(&t(l, "apps.col.name")),
            esc(&t(l, "databases.field.engine")),
            esc(&t(l, "apps.col.server")),
            esc(&t(l, "apps.col.status")),
            esc(&t(l, "databases.col.connection")),
            esc(&t(l, "databases.col.backup")),
            rows = rows,
            add = add,
        )
    };
    page(l, StatusCode::OK, "databases.title", &nav(&cx), &body)
}

fn row(cx: &Ctx, d: &DatabaseRow, can_manage: bool, can_backup: bool) -> Markup {
    let l = cx.locale;
    let mut status = esc(&t(l, &format!("databases.status.{}", d.status.as_str())));
    if let (Status::Failed, Some(code)) = (d.status, d.error_code.as_deref()) {
        status.push(html!(
            "<br>{}",
            esc(&t(l, &format!("databases.code.{code}")))
        ));
        // The captured output can name paths and versions: managers only.
        if can_manage && let Some(detail) = d.error.as_deref().filter(|s| !s.is_empty()) {
            status.push(html!(
                "<details><summary>{}</summary><pre class=\"mono\" dir=\"ltr\">{}</pre></details>",
                esc(&t(l, "deploy.logs")),
                esc(detail)
            ));
        }
    }
    let backup = match (d.engine.backup_kind(), d.has_backup) {
        (None, _) => esc(&t(l, "databases.backup.unsupported")),
        (Some(_), true) => html!(
            "<a href=\"/backups\">{}</a>",
            esc(&t(l, "databases.backup.scheduled"))
        ),
        (Some(_), false) if can_backup && d.status == Status::Running => form(
            &format!("/databases/{}/backup", d.id),
            &cx.csrf,
            &submit(l, "databases.backup.add"),
        ),
        (Some(_), false) => esc(&t(l, "databases.backup.none")),
    };
    let delete = if can_manage {
        html!(
            "<a href=\"/databases/{}/delete\">{}</a>",
            d.id,
            esc(&t(l, "databases.delete"))
        )
    } else {
        Markup::default()
    };
    html!(
        "<tr><td>{name}</td><td>{engine}</td><td>{server}</td><td>{status}</td>\
         <td class=\"mono\" dir=\"ltr\">{conn}</td><td>{backup}</td><td>{delete}</td></tr>",
        name = esc(&d.name),
        engine = engine_label(l, d.engine),
        server = esc(&d.server_name),
        conn = esc(&database::connection_string(d.engine, &d.name, None)),
        status = status,
        backup = backup,
        delete = delete,
    )
}

// ---- create ----------------------------------------------------------------

#[derive(Deserialize)]
pub struct NewForm {
    name: String,
    engine: String,
    server: String,
}

fn new_form(
    cx: &Ctx,
    status: StatusCode,
    servers: &[ServerRecord],
    error_key: Option<&str>,
    v: Option<&NewForm>,
) -> Response {
    let l = cx.locale;
    let chosen_server = v.map_or("", |f| f.server.as_str());
    let chosen_engine = v.map_or(Engine::Postgres.as_str(), |f| f.engine.as_str());
    let servers: Markup = servers
        .iter()
        .map(|s| {
            let sel = if s.id.to_string() == chosen_server {
                " selected"
            } else {
                ""
            };
            html!(
                "<option value=\"{}\"{sel}>{}</option>",
                s.id,
                esc(&s.name),
                sel = sel
            )
        })
        .collect::<Markup>();
    let engines: Markup = Engine::ALL
        .iter()
        .map(|e| {
            let sel = if e.as_str() == chosen_engine {
                " selected"
            } else {
                ""
            };
            html!(
                "<option value=\"{}\"{sel}>{}</option>",
                e.as_str(),
                engine_label(l, *e),
                sel = sel
            )
        })
        .collect::<Markup>();
    let inner = html!(
        "<p>{}</p>{}<p><label>{}<br><select name=\"server\" required>{servers}</select></label></p>\
         <p><label>{}<br><select name=\"engine\" required>{engines}</select></label></p>{}{}",
        esc(&t(l, "databases.add_intro")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        esc(&t(l, "apps.field.server")),
        esc(&t(l, "databases.field.engine")),
        field_err(
            l,
            "apps.field.name",
            "name",
            "text",
            v.map_or("", |f| f.name.as_str()),
            "required maxlength=\"40\" dir=\"ltr\"",
            err_if(
                error_key,
                &["apps.invalid.name", "databases.invalid.duplicate"]
            )
        ),
        submit(l, "databases.create"),
        servers = servers,
        engines = engines,
    );
    page(
        l,
        status,
        "databases.add",
        &nav(cx),
        &form("/databases/new", &cx.csrf, &inner),
    )
}

#[derive(Deserialize)]
pub struct NewQuery {
    #[serde(default)]
    engine: String,
}

pub async fn new_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<NewQuery>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, "databases").await {
        return r;
    }
    // From the template list: only a known engine pre-selects, anything else is ignored.
    let prefill = Engine::parse(q.engine.trim()).ok().map(|e| NewForm {
        name: String::new(),
        engine: e.as_str().to_owned(),
        server: String::new(),
    });
    match store::list_server_records(&st.pool).await {
        Ok(s) if s.is_empty() => error_page(&cx, StatusCode::OK, "apps.no_servers"),
        Ok(s) => new_form(&cx, StatusCode::OK, &s, None, prefill.as_ref()),
        Err(e) => internal(cx.locale, format_args!("list servers failed: {e}")),
    }
}

pub async fn new_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<NewForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, "databases").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let servers = match store::list_server_records(&st.pool).await {
        Ok(s) => s,
        Err(e) => {
            return internal(cx.locale, format_args!("list servers failed: {e}"));
        }
    };
    let again = |status, key| new_form(&cx, status, &servers, Some(key), Some(&f));
    let name = match database::parse_name(f.name.trim()) {
        Ok(n) => n,
        Err(k) => return again(StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    let engine = match Engine::parse(f.engine.trim()) {
        Ok(e) => e,
        Err(k) => return again(StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    let Ok(server_id) = Uuid::parse_str(f.server.trim()) else {
        return again(StatusCode::UNPROCESSABLE_ENTITY, "apps.invalid.server");
    };
    let Some(server) = servers.iter().find(|s| s.id == server_id).cloned() else {
        return again(StatusCode::UNPROCESSABLE_ENTITY, "apps.invalid.server");
    };
    let Ok(password) = new_token() else {
        return internal(
            cx.locale,
            format_args!("generating a database password failed"),
        );
    };
    let env = database::env(engine, name.as_str(), &password);
    let id = Uuid::new_v4();
    let Ok(sealed) = apps::seal_env(&st.vault, id, &env) else {
        return internal(cx.locale, format_args!("sealing the database env failed"));
    };
    let container = database::container_name(name.as_str());
    let outcome = store_db::create(
        &st.pool,
        &NewDatabase {
            id,
            name: name.as_str(),
            engine,
            server_id,
            env_enc: &sealed,
            container: &container,
        },
    )
    .await;
    match outcome {
        Ok(CreateOutcome::Created) => {}
        Ok(CreateOutcome::DuplicateName) => {
            return again(StatusCode::CONFLICT, "databases.invalid.duplicate");
        }
        Ok(CreateOutcome::NoServer) => {
            return again(StatusCode::UNPROCESSABLE_ENTITY, "apps.invalid.server");
        }
        Err(e) => {
            return internal(cx.locale, format_args!("create database failed: {e}"));
        }
    }
    audit(
        &st,
        who(a),
        actions::DATABASE_CREATE,
        &format!("database:{id}"),
        Outcome::Success,
        serde_json::json!({
            "name": name.as_str(), "engine": engine.as_str(), "server": server_id,
            "digest": engine.digest(),
        }),
    )
    .await;
    let job = CreateJob {
        id,
        name: name.as_str().to_owned(),
        engine,
        server,
        env,
        actor: who(a),
    };
    let st = st.clone();
    st.tasks.clone().job("database create", async move {
        // Logged and audited inside; nobody waits for the result here.
        let _ = run_create(st, job).await;
    });
    created_page(&cx, engine, name.as_str(), &password)
}

/// The only place the password is shown.
fn created_page(cx: &Ctx, engine: Engine, name: &str, password: &str) -> Response {
    let l = cx.locale;
    let body = html!(
        "<p>{}</p><p role=\"alert\" class=\"err\">{}</p>\
         <p>{}</p><pre class=\"mono\" dir=\"ltr\">{}</pre>\
         <p>{}</p><p><a href=\"/databases\">{}</a></p>",
        esc(&t(l, "databases.created")),
        esc(&t(l, "databases.password_once")),
        esc(&t(l, "databases.col.connection")),
        esc(&database::connection_string(engine, name, Some(password))),
        esc(&t(l, "databases.private_note")),
        esc(&t(l, "databases.title")),
    );
    page(l, StatusCode::OK, "databases.add", &nav(cx), &body)
}

struct CreateJob {
    id: Uuid,
    name: String,
    engine: Engine,
    server: ServerRecord,
    env: Vec<(String, String)>,
    actor: Option<(Uuid, qalaa_core::role::Role)>,
}

/// Why creation stopped: a stable code and a detail with the password redacted.
struct Failed {
    code: &'static str,
    detail: String,
}

/// The result is the creation's own, whether or not its status could be stored.
async fn run_create(st: AppState, job: CreateJob) -> Result<(), Failed> {
    let docker = st.docker(&job.server);
    let res = create_flow(&docker, &job).await;
    let (status, code, detail) = match &res {
        Ok(()) => (Status::Running, None, None),
        Err(f) => (Status::Failed, Some(f.code), Some(f.detail.as_str())),
    };
    if let Err(e) = store_db::set_status(&st.pool, job.id, status, code, detail).await {
        tracing::error!("database {} status not recorded: {e}", job.id);
    }
    if res.is_ok() {
        let container = database::container_name(&job.name);
        if let Err(e) = proxy_store::set_current_container(&st.pool, job.id, &container).await {
            tracing::error!("container of database {} not recorded: {e}", job.id);
        }
    }
    audit(
        &st,
        job.actor,
        actions::DATABASE_CREATE_FINISH,
        &format!("database:{}", job.id),
        if res.is_ok() {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({ "code": code }),
    )
    .await;
    res
}

/// Creates a database container again on `server` (a recovery): the same engine, name and
/// sealed password as before, through the same flow as a new database. Returns the
/// container name once the engine accepts connections.
pub(in crate::web) async fn recreate(
    st: &AppState,
    id: Uuid,
    server: ServerRecord,
) -> Result<String, (&'static str, String)> {
    let unreadable = |what: &str, e: &dyn std::fmt::Display| {
        tracing::error!("recreate database {id}: {what}: {e}");
        ("internal", what.to_owned())
    };
    let row = store_db::get(&st.pool, id)
        .await
        .map_err(|e| unreadable("the database record could not be read", &e))?
        .ok_or(("no_app", "the database no longer exists".to_owned()))?;
    let app = apps::get_app(&st.pool, id)
        .await
        .map_err(|e| unreadable("the app record could not be read", &e))?
        .ok_or(("no_app", "the app no longer exists".to_owned()))?;
    let env = apps::open_env(&st.vault, id, &app.env_enc)
        .map_err(|e| unreadable("the stored environment cannot be decrypted", &e))?;
    let container = database::container_name(&row.name);
    let job = CreateJob {
        id,
        name: row.name,
        engine: row.engine,
        server,
        env,
        actor: None,
    };
    run_create(st.clone(), job)
        .await
        .map_err(|f| ("deploy_failed", format!("{}: {}", f.code, f.detail)))?;
    Ok(container)
}

async fn create_flow(docker: &SshDocker, job: &CreateJob) -> Result<(), Failed> {
    let e = job.engine;
    let fail = |code, detail: String| Failed {
        code,
        detail: redact(&detail, job.env.get(..1).unwrap_or_default()),
    };
    docker
        .pull(&format!("{}@{}", e.repo(), e.digest()))
        .await
        .map_err(|x| fail("pull_failed", x.to_string()))?;
    let run = DbRun {
        engine: e,
        name: &job.name,
        env: &job.env,
    };
    let container = database::container_name(&job.name);
    if let Err(x) = docker.db_start(&run).await {
        return Err(match x {
            StartError::VolumeExists => fail("volume_exists", String::new()),
            // Nothing is removed here: the error may be a lost connection, with an older
            // volume of this name still on the server. The start script cleans up after
            // its own failed `docker run`.
            StartError::Failed(x) => fail("start_failed", x.to_string()),
        });
    }
    for _ in 0..READY_ATTEMPTS {
        if matches!(docker.db_ready(e, &job.name).await, Ok(true)) {
            return Ok(());
        }
        tokio::time::sleep(READY_INTERVAL).await;
    }
    let logs = docker.logs(&container, 50).await.unwrap_or_default();
    let _ = docker.remove(&container).await;
    let _ = docker.db_volume_remove(&job.name).await;
    Err(fail("not_ready", logs))
}

// ---- backup schedule ---------------------------------------------------------

pub async fn backup_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("database:{id}");
    let a = match authorize(&st, &cx, Action::ManageBackups, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let d = match store_db::get(&st.pool, id).await {
        Ok(Some(d)) => d,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get database failed: {e}"));
        }
    };
    let Some(kind) = d.engine.backup_kind() else {
        return error_page(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "databases.backup.unsupported",
        );
    };
    if d.status != Status::Running {
        return error_page(&cx, StatusCode::CONFLICT, "databases.backup.not_running");
    }
    let input = TargetInput {
        app_id: id,
        server_id: d.server_id,
        name: format!("{}-daily", d.name),
        kind: kind.as_str().to_owned(),
        container: database::container_name(&d.name),
        db_name: database::engine_db_name(&d.name),
        db_user: d.engine.user().to_owned(),
        password_env: if d.engine == Engine::Mysql {
            d.engine.password_var().to_owned()
        } else {
            String::new()
        },
        frequency: "daily".into(),
        hour: "3".into(),
        minute: "0".into(),
        retention: "7".into(),
        drill_enabled: true,
        drill_every_days: "7".into(),
        drill_image: d.engine.drill_image().to_owned(),
        ..TargetInput::default()
    };
    let new = match validate_target(&input) {
        Ok(n) => n,
        Err(k) => return error_page(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    match backups::create_target(&st.pool, &new, now_secs()).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::BACKUP_TARGET_ADD,
                &format!("backup-target:{}", new.id),
                Outcome::Success,
                serde_json::json!({
                    "app": id, "server": d.server_id, "kind": kind.as_str(),
                    "retention": new.retention, "database": true,
                }),
            )
            .await;
            st.wake.backup.notify_one();
            redirect("/databases")
        }
        Ok(false) => error_page(&cx, StatusCode::CONFLICT, "backups.invalid.duplicate"),
        Err(e) => internal(
            cx.locale,
            format_args!("add database backup target failed: {e}"),
        ),
    }
}

// ---- delete ------------------------------------------------------------------

#[derive(Deserialize)]
pub struct DeleteForm {
    confirm: String,
    #[serde(default)]
    remove_volume: Option<String>,
    #[serde(default)]
    drop_backups: Option<String>,
}

fn delete_page(
    cx: &Ctx,
    d: &DatabaseRow,
    lost: &Markup,
    status: StatusCode,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let mut body = error_key.map(|k| alert(l, k)).unwrap_or_default();
    body.push(html!(
        "<p>{}: <strong class=\"mono\">{}</strong></p>\
         <p role=\"alert\" class=\"err\">{}</p><p>{}</p>",
        esc(&t(l, "databases.delete.title")),
        esc(&d.name),
        esc(&t(l, "databases.delete.warning")),
        esc(&t(l, "databases.delete.keep_volume")),
    ));
    let volume = html!(
        "<p><label><input type=\"checkbox\" name=\"remove_volume\" value=\"yes\"> {}</label></p>",
        esc(&t(l, "databases.delete.remove_volume"))
    );
    let inner = field(
        l,
        "databases.delete.confirm_label",
        "confirm",
        "text",
        "",
        "required maxlength=\"40\" autocomplete=\"off\" dir=\"ltr\"",
    ) + &volume
        + lost
        + &submit_danger(l, "databases.delete.submit");
    body.push(form_l(
        l,
        &format!("/databases/{}/delete", d.id),
        &cx.csrf,
        &inner,
    ));
    body.push("<p><a href=\"/databases\">&larr;</a></p>");
    page(l, status, "databases.title", &nav(cx), &body)
}

async fn load(st: &AppState, cx: &Ctx, id: Uuid) -> Result<DatabaseRow, Response> {
    match store_db::get(&st.pool, id).await {
        Ok(Some(d)) => Ok(d),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(
            cx.locale,
            format_args!("get database failed: {e}"),
        )),
    }
}

pub async fn delete_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, &format!("database:{id}")).await {
        return r;
    }
    match load(&st, &cx, id).await {
        Ok(d) => {
            let lost = lost_backups(&st.pool, cx.locale, id).await;
            delete_page(&cx, &d, &lost, StatusCode::OK, None)
        }
        Err(r) => r,
    }
}

#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the checks and refusals of one request, in order"
)]
pub async fn delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<DeleteForm>,
) -> Response {
    let resource = format!("database:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let d = match load(&st, &cx, id).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let lost = lost_backups(&st.pool, cx.locale, id).await;
    if f.confirm.trim() != d.name {
        return delete_page(
            &cx,
            &d,
            &lost,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("databases.delete.mismatch"),
        );
    }
    let remove_volume = f.remove_volume.is_some();
    let server = match store::get_server(&st.pool, d.server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get server failed: {e}"));
        }
    };
    let docker = st.docker(&server);
    let gone = remove_on_server(&docker, &d.name, remove_volume).await;
    let detail = serde_json::json!({
        "name": d.name, "engine": d.engine.as_str(), "volume_removed": remove_volume && gone.is_ok(),
        "backup_records_dropped": f.drop_backups.is_some(),
    });
    if let Err(e) = gone {
        tracing::error!("database {id} not removed from its server: {e}");
        audit(
            &st,
            who(a),
            actions::DATABASE_DELETE,
            &resource,
            Outcome::Failure,
            detail,
        )
        .await;
        return delete_page(
            &cx,
            &d,
            &lost,
            StatusCode::BAD_GATEWAY,
            Some("databases.delete.failed"),
        );
    }
    // The delete takes the rules scoped to its app with it.
    let mut ending = match crate::web::monitoring::monitor_worker::retire_scoped(&st, id).await {
        Ok(e) => e,
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("monitoring: alerts not ended before a delete: {e}"),
            );
        }
    };
    if f.drop_backups.is_none()
        && let Err(e) = keep_records(&mut *ending.tx, id).await
    {
        return internal(
            cx.locale,
            format_args!("backup records not kept, so the database was not deleted: {e}"),
        );
    }
    match store_db::delete(&mut *ending.tx, id).await {
        Ok(_) => {
            if let Err(e) = ending.commit(&st).await {
                return internal(cx.locale, format_args!("delete not committed: {e}"));
            }
            audit(
                &st,
                who(a),
                actions::DATABASE_DELETE,
                &resource,
                Outcome::Success,
                detail,
            )
            .await;
            redirect("/databases")
        }
        Err(e) => {
            tracing::error!("delete database row failed: {e}");
            audit(
                &st,
                who(a),
                actions::DATABASE_DELETE,
                &resource,
                Outcome::Failure,
                detail,
            )
            .await;
            internal(cx.locale, "database delete failed")
        }
    }
}

/// Removes the container, and the volume only when asked. A volume that was never
/// created (creation failed early) is not an error.
async fn remove_on_server(
    docker: &SshDocker,
    name: &str,
    remove_volume: bool,
) -> Result<(), qalaa_core::runtime::RuntimeError> {
    docker.remove(&database::container_name(name)).await?;
    if remove_volume
        && let Err(e) = docker.db_volume_remove(name).await
        && !e.to_string().contains("No such volume")
    {
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cx() -> Ctx {
        Ctx {
            locale: Locale::En,
            csrf: "t".into(),
            ip: "203.0.113.9".into(),
            side: Default::default(),
            session: None,
        }
    }

    async fn html(r: Response) -> String {
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    }

    fn row_of(engine: Engine, status: Status) -> DatabaseRow {
        DatabaseRow {
            id: Uuid::nil(),
            name: "orders".into(),
            engine,
            server_id: Uuid::nil(),
            server_name: "srv".into(),
            status,
            error_code: None,
            error: None,
            has_backup: false,
        }
    }

    #[tokio::test]
    async fn the_created_page_shows_the_password_once_in_a_connection_string() {
        let pw = format!("pw-{}-shown", std::process::id());
        let h = html(created_page(&cx(), Engine::Postgres, "orders", &pw)).await;
        assert!(h.contains(&format!(
            "postgres://postgres:{pw}@qalaa-db-orders:5432/orders"
        )));
    }

    #[test]
    fn the_list_row_masks_the_password_and_offers_backup_for_sql_engines_only() {
        let c = cx();
        let pg = row(&c, &row_of(Engine::Postgres, Status::Running), true, true);
        assert!(pg.contains("postgres://postgres:****@qalaa-db-orders:5432/orders"));
        assert!(pg.contains("/databases/00000000-0000-0000-0000-000000000000/backup"));
        let rd = row(&c, &row_of(Engine::Redis, Status::Running), true, true);
        assert!(!rd.contains("/backup"));
        assert!(rd.contains("PostgreSQL and MySQL only"));
    }

    #[test]
    fn a_viewer_gets_neither_actions_nor_error_detail() {
        let c = cx();
        let mut d = row_of(Engine::Postgres, Status::Failed);
        d.error_code = Some("not_ready".into());
        d.error = Some("secret-looking log line".into());
        let r = row(&c, &d, false, false);
        assert!(!r.contains("secret-looking") && !r.contains("/delete") && !r.contains("<form"));
    }

    #[tokio::test]
    async fn the_delete_page_keeps_the_volume_unless_ticked() {
        let h = html(delete_page(
            &cx(),
            &row_of(Engine::Mysql, Status::Running),
            &Markup::trusted(""),
            StatusCode::OK,
            None,
        ))
        .await;
        assert!(h.contains("name=\"remove_volume\""));
        assert!(!h.contains("checked"));
    }
}
