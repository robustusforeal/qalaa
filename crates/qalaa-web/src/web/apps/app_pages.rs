//! Apps: list, create and detail with the deploy history. Deploying itself is in
//! `deploy.rs`. Stored env values are never shown, only the variable names.

use crate::html;
use crate::web::markup::Markup;
use std::collections::HashMap;

use axum::Form;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::env as app_env;
use qalaa_core::apps::{self, AppRecord, CreateOutcome, DeployStatus, NewApp};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::token::new_token;
use qalaa_core::deploy::{AppName, Digest, ImageRepo, parse_env, parse_health_path, parse_port};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::monitor::Entity;
use qalaa_core::role::Role;
use qalaa_core::scan;
use qalaa_core::scan::store as scan_store;
use qalaa_core::store::{self, ServerRecord};
use qalaa_core::templates::{self, Template};
use qalaa_core::volumes::store::{self as volumes_store, AddOutcome};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::{Authed, Ctx};
use crate::web::html::{
    alert, app_done, done_note, empty_state, err_if, esc, field, field_err, form, hidden,
    latest_note, page, redirect, submit, textarea, time,
};
use crate::web::state::AppState;

const HISTORY: i64 = 10;

pub(in crate::web) fn short(digest: &str) -> &str {
    digest.get(..19).unwrap_or(digest)
}

fn status_label(l: Locale, s: DeployStatus) -> Markup {
    esc(&t(l, &format!("deploy.status.{}", s.as_str())))
}

pub async fn list_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewApps, "apps").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let hidden = match tokio::try_join!(
        qalaa_core::database::store::ids(&st.pool),
        qalaa_core::stack::store::ids(&st.pool)
    ) {
        Ok((mut v, s)) => {
            v.extend(s);
            v
        }
        Err(e) => {
            return internal(l, format_args!("list databases and stacks failed: {e}"));
        }
    };
    let list = match apps::list_apps(&st.pool).await {
        Ok(v) => v
            .into_iter()
            .filter(|app| !hidden.contains(&app.id) && a.info.scope.allows(app.id))
            .collect::<Vec<_>>(),
        Err(e) => {
            tracing::error!("list apps failed: {e}");
            return page(
                l,
                StatusCode::INTERNAL_SERVER_ERROR,
                "apps.title",
                &nav(&cx),
                &alert(l, "apps.error"),
            );
        }
    };
    let can_add = policy::allowed(a.info.role, Action::ManageApps);
    let add = if can_add {
        html!(
            "<p><a href=\"/apps/new\">{}</a> | <a href=\"/apps/templates\">{}</a> | <a href=\"/apps/import\">{}</a> | <a href=\"/workspace\">{}</a></p>",
            esc(&t(l, "apps.add")),
            esc(&t(l, "templates.link")),
            esc(&t(l, "import.link")),
            esc(&t(l, "workspace.link"))
        )
    } else {
        Markup::default()
    };
    let add = html!(
        "{add}<p><a href=\"/databases\">{}</a> | <a href=\"/stacks\">{}</a></p>",
        esc(&t(l, "databases.link")),
        esc(&t(l, "stacks.link")),
        add = add
    );
    let rows: Markup = list
        .iter()
        .map(|app| {
            html!(
                "<tr><td><a href=\"/apps/{id}\">{name}</a></td><td>{server}</td>\
                 <td class=\"mono\">{repo}</td><td class=\"mono\">{digest}</td></tr>",
                id = app.id,
                name = esc(&app.name),
                server = esc(&app.server_name),
                repo = esc(&app.image_repo),
                digest = esc(short(&app.pinned_digest)),
            )
        })
        .collect::<Markup>();
    let body = if list.is_empty() {
        let first = if can_add {
            empty_state(l, "apps.empty_title", "apps.empty", "/apps/new", "apps.add")
        } else {
            html!("<p>{}</p>", esc(&t(l, "apps.empty")))
        };
        html!("{first}{add}", first = first, add = add)
    } else {
        html!(
            "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead>\
             <tbody>{rows}</tbody></table>{add}",
            esc(&t(l, "apps.col.name")),
            esc(&t(l, "apps.col.server")),
            esc(&t(l, "apps.col.image")),
            esc(&t(l, "apps.col.digest")),
            rows = rows,
            add = add,
        )
    };
    page(l, StatusCode::OK, "apps.title", &nav(&cx), &body)
}

// ---- create ----------------------------------------------------------------

#[derive(Deserialize)]
pub struct NewAppForm {
    name: String,
    server: String,
    repo: String,
    digest: String,
    port: String,
    #[serde(default)]
    health: String,
    #[serde(default)]
    env: String,
    /// Id of the template the form was opened from. Only selects which secrets to
    /// generate; it is checked against the built-in list.
    #[serde(default)]
    template: String,
}

struct Valid {
    name: AppName,
    server: Uuid,
    repo: ImageRepo,
    /// None for a template whose pinned tag is still to be looked up on the server.
    digest: Option<Digest>,
    port: u16,
    health: String,
    env: Vec<(String, String)>,
    template: Option<&'static Template>,
}

/// The template whose pinned tag stands in for an empty digest field. A repository the
/// operator changed is another image, so the template's tag says nothing about it.
fn tagged_template(f: &NewAppForm) -> Option<&'static Template> {
    let tpl = templates::find(f.template.trim())?;
    (f.digest.trim().is_empty() && f.repo.trim() == tpl.repo).then_some(tpl)
}

/// Validated input. The error is the i18n key to show.
fn validate(f: &NewAppForm) -> Result<Valid, &'static str> {
    let health = if f.health.trim().is_empty() {
        "/"
    } else {
        f.health.trim()
    };
    Ok(Valid {
        name: AppName::parse(f.name.trim())?,
        server: Uuid::parse_str(f.server.trim()).map_err(|_| "apps.invalid.server")?,
        repo: ImageRepo::parse(f.repo.trim())?,
        digest: match tagged_template(f) {
            Some(_) => None,
            None => Some(Digest::parse(f.digest.trim())?),
        },
        port: parse_port(&f.port)?,
        health: parse_health_path(health)?,
        env: parse_env(&f.env)?,
        template: match f.template.trim() {
            "" => None,
            id => Some(templates::find(id).ok_or("templates.unknown")?),
        },
    })
}

fn new_form(
    cx: &Ctx,
    status: StatusCode,
    servers: &[ServerRecord],
    error_key: Option<&str>,
    v: Option<&NewAppForm>,
    room: &HashMap<Uuid, Room>,
) -> Response {
    let l = cx.locale;
    let g = |f: fn(&NewAppForm) -> &str| v.map_or("", f);
    let chosen = g(|n| &n.server);
    let tpl = templates::find(g(|n| &n.template));
    let options: Markup = servers
        .iter()
        .map(|s| {
            let sel = if s.id.to_string() == chosen {
                " selected"
            } else {
                ""
            };
            let free = tpl
                .zip(room.get(&s.id))
                .map(|(x, r)| room_note(l, x, r))
                .unwrap_or_default();
            html!(
                "<option value=\"{}\"{sel}>{}{}</option>",
                s.id,
                esc(&s.name),
                esc(&free),
                sel = sel
            )
        })
        .collect::<Markup>();
    let inner = html!(
        "<p>{}</p>{}{}<p><label>{}<br><select name=\"server\" required>{options}</select></label></p>{}{}{}{}{}{}{}",
        esc(&t(l, "apps.add_intro")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        tpl.map(|x| template_notes(l, x)).unwrap_or_default(),
        esc(&t(l, "apps.field.server")),
        field_err(
            l,
            "apps.field.name",
            "name",
            "text",
            g(|n| &n.name),
            "required maxlength=\"40\" dir=\"ltr\"",
            err_if(error_key, &["apps.invalid.name", "apps.invalid.duplicate"])
        ),
        field_err(
            l,
            "apps.field.repo",
            "repo",
            "text",
            g(|n| &n.repo),
            "required maxlength=\"255\" dir=\"ltr\"",
            err_if(error_key, &["apps.invalid.repo"])
        ),
        field_err(
            l,
            "apps.field.digest",
            "digest",
            "text",
            g(|n| &n.digest),
            if tpl.is_some() {
                "maxlength=\"71\" dir=\"ltr\" placeholder=\"sha256:\""
            } else {
                "required maxlength=\"71\" dir=\"ltr\" placeholder=\"sha256:\""
            },
            err_if(error_key, &["apps.invalid.digest"])
        ),
        field_err(
            l,
            "apps.field.port",
            "port",
            "number",
            g(|n| &n.port),
            "required min=\"1\" max=\"65535\"",
            err_if(error_key, &["apps.invalid.port"])
        ),
        field_err(
            l,
            "apps.field.health",
            "health",
            "text",
            if v.is_some() { g(|n| &n.health) } else { "/" },
            "maxlength=\"200\" dir=\"ltr\"",
            err_if(error_key, &["apps.invalid.health"])
        ),
        textarea(
            l,
            "apps.field.env",
            "env",
            g(|n| &n.env),
            "dir=\"ltr\" autocomplete=\"off\" spellcheck=\"false\""
        ),
        submit(l, "apps.create"),
        options = options,
    ) + &tpl.map(|x| hidden("template", x.id)).unwrap_or_default();
    page(
        l,
        status,
        "apps.add",
        &nav(cx),
        &form("/apps/new", &cx.csrf, &inner),
    )
}

/// What monitoring last measured as free on a server, in MB. Either figure may be missing.
#[derive(Default, Clone, Copy)]
struct Room {
    ram: Option<f64>,
    disk: Option<f64>,
}

/// Free RAM and root disk per server from the last ten minutes of samples. Without samples,
/// or if they cannot be read, the form simply shows no figures: installing still works.
async fn free_room(
    pool: &sqlx::PgPool,
    servers: &[ServerRecord],
    template: &str,
) -> HashMap<Uuid, Room> {
    // Only a template form shows figures.
    if templates::find(template).is_none() {
        return HashMap::new();
    }
    let latest = match qalaa_core::monitor::store::latest(pool).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("free memory and disk not read: {e}");
            return HashMap::new();
        }
    };
    let value = |target: &str, metric: &str| {
        latest
            .iter()
            .find(|x| x.target == target && x.metric == metric)
            .map(|x| x.value)
    };
    servers
        .iter()
        .map(|s| {
            let room = Room {
                ram: value(&Entity::Server.target(s.id), "mem_free_mb"),
                disk: value(&Entity::Disk("/".into()).target(s.id), "disk_free_mb"),
            };
            (s.id, room)
        })
        .collect()
}

/// The text after a server's name: what is free, and whether the template may not fit.
fn room_note(l: Locale, tpl: &Template, r: &Room) -> String {
    let part = |key: &str, mb: Option<f64>| mb.map(|v| format!("{} {v:.0} MB", t(l, key)));
    let parts: Vec<String> = [part("store.ram", r.ram), part("store.disk", r.disk)]
        .into_iter()
        .flatten()
        .collect();
    if parts.is_empty() {
        return String::new();
    }
    let short = |free: Option<f64>, need: u32| free.is_some_and(|v| v < f64::from(need));
    let tight = if short(r.ram, tpl.min_ram_mb) || short(r.disk, tpl.min_disk_mb) {
        format!(": {}", t(l, "templates.room.tight"))
    } else {
        String::new()
    };
    format!(
        " ({} {}){tight}",
        t(l, "templates.room.free"),
        parts.join(", ")
    )
}

/// The tag the panel resolves and the secrets that will be generated, for a template form.
fn template_notes(l: Locale, tpl: &Template) -> Markup {
    let generated: Vec<&str> = tpl.generated_keys().collect();
    let gen_note = if generated.is_empty() {
        Markup::default()
    } else {
        html!(
            "<p>{} <span class=\"mono\">{}</span></p>",
            esc(&t(l, "templates.generated")),
            esc(&generated.join(", "))
        )
    };
    let volume_note = if tpl.volumes.is_empty() {
        Markup::default()
    } else {
        let paths: Vec<&str> = tpl.volumes.iter().map(|(_, p)| *p).collect();
        html!(
            "<p>{} <span class=\"mono\" dir=\"ltr\">{}</span></p>",
            esc(&t(l, "templates.volumes")),
            esc(&paths.join(", "))
        )
    };
    html!(
        "<h2>{}</h2><p>{}</p><p>{} <span class=\"mono\" dir=\"ltr\">{}:{}</span></p><p>{} {} {} MB, {} {} MB</p>{gen_note}{volume_note}",
        esc(tpl.name),
        esc(&desc(l, tpl)),
        esc(&t(l, "templates.hint")),
        esc(tpl.repo),
        esc(tpl.tag),
        esc(&t(l, "templates.room.needs")),
        esc(&t(l, "store.ram")),
        tpl.min_ram_mb,
        esc(&t(l, "store.disk")),
        tpl.min_disk_mb,
        gen_note = gen_note,
        volume_note = volume_note,
    )
}

/// The description of a template, from the catalog of the page language.
pub(in crate::web) fn desc(l: Locale, tpl: &Template) -> String {
    t(l, tpl.desc_key)
}

#[derive(Deserialize)]
pub struct NewQuery {
    #[serde(default)]
    template: String,
}

/// The form pre-filled from a template. Server and digest stay empty; an empty digest means
/// the pinned tag is looked up on the chosen server when the form is sent.
fn from_template(tpl: &Template) -> NewAppForm {
    NewAppForm {
        name: tpl.id.to_owned(),
        server: String::new(),
        repo: tpl.repo.to_owned(),
        digest: String::new(),
        port: tpl.port.to_string(),
        health: tpl.health.to_owned(),
        env: tpl.env_lines(),
        template: tpl.id.to_owned(),
    }
}

pub async fn new_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<NewQuery>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, "apps").await {
        return r;
    }
    let prefill = match q.template.trim() {
        "" => None,
        id => match templates::find(id) {
            Some(tpl) => Some(from_template(tpl)),
            None => {
                return crate::web::deploys::deploy::refused(
                    &cx,
                    StatusCode::NOT_FOUND,
                    "templates.unknown",
                );
            }
        },
    };
    match store::list_server_records(&st.pool).await {
        Ok(s) if s.is_empty() => page(
            cx.locale,
            StatusCode::OK,
            "apps.add",
            &nav(&cx),
            &alert(cx.locale, "apps.no_servers"),
        ),
        Ok(s) => {
            let room = free_room(&st.pool, &s, q.template.trim()).await;
            new_form(&cx, StatusCode::OK, &s, None, prefill.as_ref(), &room)
        }
        Err(e) => internal(cx.locale, format_args!("list servers failed: {e}")),
    }
}

#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the checks and refusals of one request, in order"
)]
pub async fn new_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<NewAppForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, "apps").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let servers = match store::list_server_records(&st.pool).await {
        Ok(s) => s,
        Err(e) => {
            return internal(cx.locale, format_args!("list servers failed: {e}"));
        }
    };
    // The figures are read only when the form comes back, never on the way to a create.
    let again = async |status, key| {
        let room = free_room(&st.pool, &servers, &f.template).await;
        new_form(&cx, status, &servers, Some(key), Some(&f), &room)
    };
    let v = match validate(&f) {
        Ok(v) => v,
        Err(k) => return again(StatusCode::UNPROCESSABLE_ENTITY, k).await,
    };
    let mut v = v;
    if let Some(tpl) = v.template {
        match tpl.complete_env(&v.env, || new_token().ok()) {
            Ok(env) => v.env = env,
            Err(k) => return again(StatusCode::UNPROCESSABLE_ENTITY, k).await,
        }
    }
    // Last, so that a form with a mistake never waits for a server.
    let (digest, resolved_tag) = match (v.digest, tagged_template(&f)) {
        (Some(d), _) => (d, None),
        (None, Some(tpl)) => {
            match apps::name_taken(&st.pool, v.name.as_str()).await {
                Ok(false) => {}
                Ok(true) => return again(StatusCode::CONFLICT, "apps.invalid.duplicate").await,
                Err(e) => {
                    return internal(cx.locale, format_args!("app name lookup failed: {e}"));
                }
            }
            let Some(server) = servers.iter().find(|s| s.id == v.server) else {
                return again(StatusCode::UNPROCESSABLE_ENTITY, "apps.invalid.server").await;
            };
            match st.docker(server).resolve_digest(&v.repo, tpl.tag).await {
                Ok(d) => (d, Some(tpl.tag)),
                Err(e) => {
                    tracing::warn!("digest of {}:{} not resolved: {e}", tpl.repo, tpl.tag);
                    return again(StatusCode::BAD_GATEWAY, "apps.digest.unresolved").await;
                }
            }
        }
        (None, None) => {
            return again(StatusCode::UNPROCESSABLE_ENTITY, "apps.invalid.digest").await;
        }
    };
    let id = Uuid::new_v4();
    let Ok(sealed) = apps::seal_env(&st.vault, id, &v.env) else {
        return internal(cx.locale, format_args!("sealing the app env failed"));
    };
    let outcome = apps::create_app(
        &st.pool,
        &NewApp {
            id,
            name: v.name.as_str(),
            server_id: v.server,
            image_repo: v.repo.as_str(),
            digest: digest.as_str(),
            port: v.port,
            health_path: &v.health,
            env_enc: &sealed,
        },
    )
    .await;
    let resource = format!("app:{id}");
    match outcome {
        Ok(CreateOutcome::Created) => {
            // A template's volumes are part of the app: without them it would run with no
            // data directory, so a failure undoes the creation (no deploy exists yet).
            if let Some(tpl) = v.template
                && !add_template_volumes(&st, who(a), id, tpl).await
            {
                if let Err(e) = volumes_store::delete_app(&st.pool, id, None).await {
                    tracing::error!("app {id} left behind after a volume failure: {e}");
                }
                return again(StatusCode::CONFLICT, "volumes.conflict.taken").await;
            }
            let keys: Vec<&str> = v.env.iter().map(|(k, _)| k.as_str()).collect();
            audit(
                &st,
                who(a),
                actions::APP_CREATE,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "name": v.name.as_str(), "server": v.server, "image": v.repo.as_str(),
                    "digest": digest.as_str(), "resolved_tag": resolved_tag, "env_keys": keys,
                }),
            )
            .await;
            if let Err(e) = app_env::record_names(&st.pool, id, &keys).await {
                tracing::error!("env names of app {id} not recorded: {e}");
            }
            app_done(id, "app_created")
        }
        Ok(CreateOutcome::DuplicateName) => {
            again(StatusCode::CONFLICT, "apps.invalid.duplicate").await
        }
        Ok(CreateOutcome::NoServer) => {
            again(StatusCode::UNPROCESSABLE_ENTITY, "apps.invalid.server").await
        }
        Err(e) => internal(cx.locale, format_args!("create app failed: {e}")),
    }
}

/// Creates the volumes a template asks for. A failure is logged and audited, never silent,
/// and stops at the first one. True when every volume exists.
async fn add_template_volumes(
    st: &AppState,
    actor: Option<(Uuid, Role)>,
    id: Uuid,
    tpl: &Template,
) -> bool {
    for (name, path) in tpl.volumes {
        let outcome = volumes_store::add(&st.pool, id, name, path).await;
        let ok = matches!(outcome, Ok(AddOutcome::Added));
        if !ok {
            tracing::error!("template volume {name} of app {id} not created: {outcome:?}");
        }
        audit(
            st,
            actor,
            actions::VOLUME_ADD,
            &format!("app:{id}"),
            if ok {
                Outcome::Success
            } else {
                Outcome::Failure
            },
            serde_json::json!({ "name": name, "path": path, "template": tpl.id }),
        )
        .await;
        if !ok {
            return false;
        }
    }
    true
}

// ---- detail ----------------------------------------------------------------

/// `offer_override`: a freeze window applies now and the viewer is the Owner, who may
/// deploy anyway by ticking the box. `offer_scan`: the same for a blocking scan rule.
pub fn deploy_form(cx: &Ctx, app: &AppRecord, offer_override: bool, offer_scan: bool) -> Markup {
    let l = cx.locale;
    let override_box = if offer_override {
        html!(
            "<p><label><input type=\"checkbox\" name=\"override_freeze\" value=\"on\"> {}</label></p>",
            esc(&t(l, "gate.override"))
        )
    } else {
        Markup::default()
    };
    let override_box = if offer_scan {
        html!(
            "{override_box}{}",
            crate::web::deploys::scan::override_box(l),
            override_box = override_box
        )
    } else {
        override_box
    };
    // A fresh key per page view: a double click or a replayed POST reuses it and cannot
    // start a second deploy, while a new page view is a new, deliberate attempt.
    let key = new_token().unwrap_or_default();
    let rollout = if app.current_container.is_some() {
        crate::web::deploys::rollout::deploy_fields(l)
    } else {
        Markup::default()
    };
    let inner = html!(
        "{}{}{rollout}{override_box}{}",
        field(
            l,
            "deploy.digest",
            "digest",
            "text",
            &app.pinned_digest,
            "required maxlength=\"71\" dir=\"ltr\""
        ),
        hidden("key", &key),
        submit(l, "deploy.button"),
        rollout = rollout,
        override_box = override_box,
    );
    form(&format!("/apps/{}/deploy", app.id), &cx.csrf, &inner)
}

fn info_table(l: Locale, app: &AppRecord) -> Markup {
    let row = |k: &str, v: Markup| {
        html!(
            "<tr><th scope=\"row\">{}</th><td>{v}</td></tr>",
            esc(&t(l, k)),
            v = v
        )
    };
    html!(
        "<table>{}{}{}{}{}</table>",
        row("apps.col.server", esc(&app.server_name)),
        row(
            "apps.col.image",
            html!("<span class=\"mono\">{}</span>", esc(&app.image_repo))
        ),
        row(
            "apps.col.digest",
            html!("<span class=\"mono\">{}</span>", esc(&app.pinned_digest))
        ),
        row("apps.field.port", html!("{}", app.internal_port)),
        row(
            "apps.field.health",
            html!("<span class=\"mono\">{}</span>", esc(&app.health_path))
        ),
    )
}

/// The last deployments, each with why it failed for those who may see that.
fn history_table(
    st: &AppState,
    l: Locale,
    role: Role,
    id: Uuid,
    history: &[apps::DeploymentRow],
    scans: &[scan_store::StoredScan],
) -> Markup {
    let can_manage = policy::allowed(role, Action::ManageApps);
    let view_logs = policy::allowed(role, Action::ViewLogs);
    let rows: Markup = history
        .iter()
        .map(|d| {
            let why = match (&d.error_code, can_manage || st.cfg.demo) {
                (Some(code), true) => html!(
                    "{}<details><summary>{}</summary><pre class=\"mono\" dir=\"ltr\">{}\n{}</pre></details>",
                    esc(&t(l, &format!("deploy.code.{code}"))),
                    esc(&t(l, "deploy.logs")),
                    esc(d.error.as_deref().unwrap_or("")),
                    esc(d.logs.as_deref().unwrap_or("")),
                ),
                (Some(code), false) => esc(&t(l, &format!("deploy.code.{code}"))),
                (None, _) => {
                    let note = d.error.as_deref().map_or_else(|| html!("-"), esc);
                    note + &saved_logs(l, d.logs.as_deref().filter(|_| view_logs))
                }
            };
            let badge = if d.rollback_of.is_some() {
                html!(" ({})", esc(&t(l, "rollback.badge")))
            } else {
                Markup::default()
            };
            let scan_note = scans
                .iter()
                .find(|s| s.deployment == d.id)
                .map(|s| crate::web::deploys::scan::badge(l, s))
                .unwrap_or_default();
            html!(
                "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}{badge}</td><td>{why}{scan_note}</td></tr>",
                time(&d.created_at),
                esc(short(&d.digest)),
                status_label(l, d.status), badge = badge, why = why, scan_note = scan_note,
            )
        })
        .collect::<Markup>();
    let hist = if history.is_empty() {
        html!("<p>{}</p>", esc(&t(l, "apps.detail.no_history")))
    } else {
        html!(
            "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
            esc(&t(l, "apps.col.time")),
            esc(&t(l, "apps.col.digest")),
            esc(&t(l, "apps.col.status")),
            esc(&t(l, "apps.col.result")),
            rows = rows,
        )
    };
    let hist = hist + &latest_note(l, history.len(), HISTORY);
    if history
        .first()
        .is_some_and(|d| crate::web::deploys::progress::deploying(d.status))
    {
        return crate::web::deploys::progress::follow_link(l, id) + &hist;
    }
    hist
}

/// The blocks of the app page that each feature owns.
async fn feature_sections(
    st: &AppState,
    cx: &Ctx,
    app: &AppRecord,
    a: &Authed,
    can_manage: bool,
    scans: &[scan_store::StoredScan],
) -> Markup {
    let domains = crate::web::domains::domain_pages::section(st, cx, app, can_manage).await;
    let secrets = crate::web::apps::secrets::section(st, cx, app, can_manage).await;
    let restart = crate::web::deploys::restart::section(cx, app, can_manage);
    let rollout = crate::web::deploys::rollout::section(st, cx, app, can_manage).await;
    let gate = crate::web::deploys::approvals::section(st, cx, app, a).await;
    let rollback = crate::web::deploys::rollback::section(st, cx, app, can_manage).await;
    let health = crate::web::apps::health::section(st, cx, app, can_manage).await;
    let auto_rollback = crate::web::deploys::autorollback::section(st, cx, app, can_manage).await;
    let scan_rule = crate::web::deploys::scan::section(
        st,
        cx,
        app,
        policy::allowed(a.info.role, Action::ManageDeployPolicy),
        scans,
    )
    .await;
    let limits = crate::web::apps::limits::section(st, cx, app, can_manage).await;
    let maintenance = crate::web::apps::maintenance::section(st, cx, app, can_manage).await;
    let volumes = crate::web::apps::volumes::section(st, cx, app, can_manage).await;
    let jobs = crate::web::apps::jobs::section(st, cx, app, can_manage).await;
    // In page order.
    [
        rollout,
        restart,
        gate,
        rollback,
        auto_rollback,
        scan_rule,
        health,
        limits,
        volumes,
        maintenance,
        jobs,
        secrets,
        domains,
    ]
    .into_iter()
    .collect()
}

pub async fn detail_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ViewApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    match qalaa_core::database::store::is_database(&st.pool, id).await {
        Ok(false) => {}
        Ok(true) => return redirect("/databases"),
        Err(e) => {
            return internal(l, format_args!("database check failed: {e}"));
        }
    }
    if let Some(r) = crate::web::apps::stacks::redirect_stack(&st, l, id).await {
        return r;
    }
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("get app failed: {e}"));
        }
    };
    let history = match apps::list_deployments(&st.pool, id, HISTORY).await {
        Ok(h) => h,
        Err(e) => {
            return internal(l, format_args!("list deployments failed: {e}"));
        }
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageApps);
    let scans = match scan_store::list_for_app(&st.pool, id, HISTORY).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("scans of app {id} unavailable: {e}");
            Vec::new()
        }
    };
    let info = info_table(l, &app);
    let deploy = if can_manage {
        let is_owner = a.info.role == Role::Owner;
        let offer = is_owner
            && crate::web::deploys::approvals::frozen_now(&st, id)
                .await
                .unwrap_or(false);
        let offer_scan = is_owner
            && scan_store::get_policy(&st.pool, id)
                .await
                .is_ok_and(|p| p.mode == scan::Mode::Block);
        html!(
            "<h2>{}</h2>{}",
            esc(&t(l, "deploy.title")),
            deploy_form(&cx, &app, offer, offer_scan)
        )
    } else {
        Markup::default()
    };
    let hist = history_table(&st, l, a.info.role, app.id, &history, &scans);
    let sections = feature_sections(&st, &cx, &app, a, can_manage, &scans).await;
    let logs_link = html!(
        "{}{}<br><a href=\"/apps/{}/usage\">{}</a>",
        crate::web::apps::logs::link(l, app.id, a.info.role),
        crate::web::apps::move_app::link(l, app.id, a.info.role),
        app.id,
        esc(&t(l, "usage.link")),
    );
    let done = done_note(l, &cx.side.query);
    let body = html!(
        "<h2>{}</h2>{done}<p><a href=\"/apps/{}/builds\">{}</a><br><a href=\"/apps/{}/previews\">{}</a>{logs_link}</p>{info}{deploy}{sections}<h2>{}</h2>{hist}",
        esc(&app.name),
        app.id,
        esc(&t(l, "builds.title")),
        app.id,
        esc(&t(l, "previews.title")),
        esc(&t(l, "apps.detail.history")),
        done = done,
        logs_link = logs_link,
        info = info,
        deploy = deploy,
        sections = sections,
        hist = hist,
    );
    page(l, StatusCode::OK, "apps.title", &nav(&cx), &body)
}

/// The lines kept of a version that an automatic rollback removed, folded away. Empty when
/// there are none, or the reader may not see logs (then None is passed).
fn saved_logs(l: Locale, logs: Option<&str>) -> Markup {
    logs.map_or_else(Markup::default, |logs| {
        html!(
            "<details><summary>{}</summary><pre class=\"mono\" dir=\"ltr\">{}</pre></details>",
            esc(&t(l, "autorollback.logs")),
            esc(logs)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn input() -> NewAppForm {
        NewAppForm {
            name: "web".into(),
            server: Uuid::new_v4().to_string(),
            repo: "ghcr.io/acme/web".into(),
            digest: D.into(),
            port: "8080".into(),
            health: String::new(),
            env: "A=1".into(),
            template: String::new(),
        }
    }

    #[test]
    fn accepts_a_normal_app_and_defaults_the_health_path() {
        let v = validate(&input()).ok().unwrap();
        assert_eq!((v.port, v.health.as_str()), (8080, "/"));
    }

    #[test]
    fn refuses_tags_and_bad_fields() {
        let mut f = input();
        f.digest = "latest".into();
        assert_eq!(validate(&f).err(), Some("apps.invalid.digest"));
        let mut f = input();
        f.repo = "ghcr.io/acme/web:1.0".into();
        assert_eq!(validate(&f).err(), Some("apps.invalid.repo"));
        let mut f = input();
        f.server = "nope".into();
        assert_eq!(validate(&f).err(), Some("apps.invalid.server"));
        let mut f = input();
        f.name = "Web;rm".into();
        assert_eq!(validate(&f).err(), Some("apps.invalid.name"));
    }

    #[test]
    fn only_an_untouched_template_may_leave_the_digest_empty() {
        let mut f = from_template(templates::find("whoami").unwrap());
        f.server = Uuid::new_v4().to_string();
        let v = validate(&f).ok().unwrap();
        assert!(v.digest.is_none() && tagged_template(&f).is_some());
        f.digest = D.into();
        assert!(validate(&f).ok().unwrap().digest.is_some());
        assert!(tagged_template(&f).is_none());
        // Another repository is another image: the template's tag says nothing about it.
        f.digest = String::new();
        f.repo = "ghcr.io/acme/web".into();
        assert_eq!(validate(&f).err(), Some("apps.invalid.digest"));
        // And an app that did not come from a template still needs its digest.
        let mut f = input();
        f.digest = String::new();
        assert_eq!(validate(&f).err(), Some("apps.invalid.digest"));
    }

    #[test]
    fn template_is_checked_against_the_built_in_list() {
        let mut f = input();
        f.template = "mailpit".into();
        assert_eq!(
            validate(&f).ok().unwrap().template.map(|t| t.id),
            Some("mailpit")
        );
        f.template = "evil".into();
        assert_eq!(validate(&f).err(), Some("templates.unknown"));
    }

    #[tokio::test]
    async fn template_form_is_prefilled_and_hides_generated_secrets() {
        let cx = Ctx {
            locale: Locale::En,
            csrf: "t".into(),
            ip: "203.0.113.9".into(),
            side: Default::default(),
            session: None,
        };
        let tpl = templates::find("searxng").unwrap();
        let prefill = from_template(tpl);
        let res = new_form(
            &cx,
            StatusCode::OK,
            &[],
            None,
            Some(&prefill),
            &HashMap::new(),
        );
        let body = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("searxng/searxng") && html.contains("value=\"8080\""));
        assert!(html.contains("SEARXNG_LIMITER=false"));
        assert!(html.contains("name=\"template\" value=\"searxng\""));
        // The key is named as generated, but no value for it is in the form.
        assert!(!html.contains("SEARXNG_SECRET="));
    }

    #[test]
    fn short_digest_is_prefix_plus_twelve() {
        assert_eq!(short(D), "sha256:0123456789ab");
        assert_eq!(short("x"), "x");
    }
}
