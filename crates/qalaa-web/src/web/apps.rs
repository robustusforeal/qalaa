//! Apps: list, create and detail with the deploy history. Deploying itself is in
//! `deploy.rs`. Stored env values are never shown, only the variable names.

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::app_env;
use qalaa_core::apps::{self, AppRecord, CreateOutcome, DeployStatus, NewApp};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::token::new_token;
use qalaa_core::deploy::{AppName, Digest, ImageRepo, parse_env, parse_health_path, parse_port};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store::{self, ServerRecord};
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::common::{audit, authorize, internal, nav, not_found, who};
use super::ctx::Ctx;
use super::html::{alert, esc, field, form, hidden, page, redirect, submit, textarea};
use super::state::AppState;

const HISTORY: i64 = 10;

pub(super) fn short(digest: &str) -> &str {
    digest.get(..19).unwrap_or(digest)
}

fn status_label(l: Locale, s: DeployStatus) -> String {
    esc(&t(l, &format!("deploy.status.{}", s.as_str())))
}

pub async fn list_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewApps, "apps").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let list = match apps::list_apps(&st.pool).await {
        Ok(v) => v,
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
    let add = if policy::allowed(a.info.role, Action::ManageApps) {
        format!(
            "<p><a href=\"/apps/new\">{}</a></p>",
            esc(&t(l, "apps.add"))
        )
    } else {
        String::new()
    };
    let rows: String = list
        .iter()
        .map(|app| {
            format!(
                "<tr><td><a href=\"/apps/{id}\">{name}</a></td><td>{server}</td>\
                 <td class=\"mono\">{repo}</td><td class=\"mono\">{digest}</td></tr>",
                id = app.id,
                name = esc(&app.name),
                server = esc(&app.server_name),
                repo = esc(&app.image_repo),
                digest = esc(short(&app.pinned_digest)),
            )
        })
        .collect();
    let body = if list.is_empty() {
        format!("<p>{}</p>{add}", esc(&t(l, "apps.empty")))
    } else {
        format!(
            "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead>\
             <tbody>{rows}</tbody></table>{add}",
            esc(&t(l, "apps.col.name")),
            esc(&t(l, "apps.col.server")),
            esc(&t(l, "apps.col.image")),
            esc(&t(l, "apps.col.digest")),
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
}

struct Valid {
    name: AppName,
    server: Uuid,
    repo: ImageRepo,
    digest: Digest,
    port: u16,
    health: String,
    env: Vec<(String, String)>,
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
        digest: Digest::parse(f.digest.trim())?,
        port: parse_port(&f.port)?,
        health: parse_health_path(health)?,
        env: parse_env(&f.env)?,
    })
}

fn new_form(
    cx: &Ctx,
    status: StatusCode,
    servers: &[ServerRecord],
    error_key: Option<&str>,
    v: Option<&NewAppForm>,
) -> Response {
    let l = cx.locale;
    let g = |f: fn(&NewAppForm) -> &str| v.map_or("", f);
    let chosen = g(|n| &n.server);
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
    let inner = format!(
        "<p>{}</p>{}<p><label>{}<br><select name=\"server\" required>{options}</select></label></p>{}{}{}{}{}{}{}",
        esc(&t(l, "apps.add_intro")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        esc(&t(l, "apps.field.server")),
        field(
            l,
            "apps.field.name",
            "name",
            "text",
            g(|n| &n.name),
            "required maxlength=\"40\" dir=\"ltr\""
        ),
        field(
            l,
            "apps.field.repo",
            "repo",
            "text",
            g(|n| &n.repo),
            "required maxlength=\"255\" dir=\"ltr\""
        ),
        field(
            l,
            "apps.field.digest",
            "digest",
            "text",
            g(|n| &n.digest),
            "required maxlength=\"71\" dir=\"ltr\" placeholder=\"sha256:\""
        ),
        field(
            l,
            "apps.field.port",
            "port",
            "number",
            g(|n| &n.port),
            "required min=\"1\" max=\"65535\""
        ),
        field(
            l,
            "apps.field.health",
            "health",
            "text",
            if v.is_some() { g(|n| &n.health) } else { "/" },
            "maxlength=\"200\" dir=\"ltr\""
        ),
        textarea(
            l,
            "apps.field.env",
            "env",
            g(|n| &n.env),
            "dir=\"ltr\" autocomplete=\"off\" spellcheck=\"false\""
        ),
        submit(l, "apps.create"),
    );
    page(
        l,
        status,
        "apps.add",
        &nav(cx),
        &form("/apps/new", &cx.csrf, &inner),
    )
}

pub async fn new_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, "apps").await {
        return r;
    }
    match store::list_server_records(&st.pool).await {
        Ok(s) if s.is_empty() => page(
            cx.locale,
            StatusCode::OK,
            "apps.add",
            &nav(&cx),
            &alert(cx.locale, "apps.no_servers"),
        ),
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
    Form(f): Form<NewAppForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, "apps").await {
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
    let again = |status, key| new_form(&cx, status, &servers, Some(key), Some(&f));
    let v = match validate(&f) {
        Ok(v) => v,
        Err(k) => return again(StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    let id = Uuid::new_v4();
    let Ok(sealed) = apps::seal_env(&st.vault, id, &v.env) else {
        tracing::error!("sealing the app env failed");
        return internal(cx.locale);
    };
    let outcome = apps::create_app(
        &st.pool,
        &NewApp {
            id,
            name: v.name.as_str(),
            server_id: v.server,
            image_repo: v.repo.as_str(),
            digest: v.digest.as_str(),
            port: v.port,
            health_path: &v.health,
            env_enc: &sealed,
        },
    )
    .await;
    let resource = format!("app:{id}");
    match outcome {
        Ok(CreateOutcome::Created) => {
            let keys: Vec<&str> = v.env.iter().map(|(k, _)| k.as_str()).collect();
            audit(
                &st,
                who(a),
                actions::APP_CREATE,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "name": v.name.as_str(), "server": v.server, "image": v.repo.as_str(),
                    "digest": v.digest.as_str(), "env_keys": keys,
                }),
            )
            .await;
            if let Err(e) = app_env::record_names(&st.pool, id, &keys).await {
                tracing::error!("env names of app {id} not recorded: {e}");
            }
            redirect(&format!("/apps/{id}"))
        }
        Ok(CreateOutcome::DuplicateName) => again(StatusCode::CONFLICT, "apps.invalid.duplicate"),
        Ok(CreateOutcome::NoServer) => {
            again(StatusCode::UNPROCESSABLE_ENTITY, "apps.invalid.server")
        }
        Err(e) => {
            tracing::error!("create app failed: {e}");
            internal(cx.locale)
        }
    }
}

// ---- detail ----------------------------------------------------------------

pub fn deploy_form(cx: &Ctx, app: &AppRecord) -> String {
    let l = cx.locale;
    // A fresh key per page view: a double click or a replayed POST reuses it and cannot
    // start a second deploy, while a new page view is a new, deliberate attempt.
    let key = new_token().unwrap_or_default();
    let inner = format!(
        "{}{}{}",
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
    );
    form(&format!("/apps/{}/deploy", app.id), &cx.csrf, &inner)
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
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found(l),
        Err(e) => {
            tracing::error!("get app failed: {e}");
            return internal(l);
        }
    };
    let history = match apps::list_deployments(&st.pool, id, HISTORY).await {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("list deployments failed: {e}");
            return internal(l);
        }
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageApps);
    let row = |k: &str, v: String| format!("<tr><th>{}</th><td>{v}</td></tr>", esc(&t(l, k)));
    let info = format!(
        "<table>{}{}{}{}{}</table>",
        row("apps.col.server", esc(&app.server_name)),
        row(
            "apps.col.image",
            format!("<span class=\"mono\">{}</span>", esc(&app.image_repo))
        ),
        row(
            "apps.col.digest",
            format!("<span class=\"mono\">{}</span>", esc(&app.pinned_digest))
        ),
        row("apps.field.port", app.internal_port.to_string()),
        row(
            "apps.field.health",
            format!("<span class=\"mono\">{}</span>", esc(&app.health_path))
        ),
    );
    let deploy = if can_manage {
        format!(
            "<h3>{}</h3>{}",
            esc(&t(l, "deploy.title")),
            deploy_form(&cx, &app)
        )
    } else {
        String::new()
    };
    let rows: String = history
        .iter()
        .map(|d| {
            let why = match (&d.error_code, can_manage) {
                (Some(code), true) => format!(
                    "{}<details><summary>{}</summary><pre class=\"mono\" dir=\"ltr\">{}\n{}</pre></details>",
                    esc(&t(l, &format!("deploy.code.{code}"))),
                    esc(&t(l, "deploy.logs")),
                    esc(d.error.as_deref().unwrap_or("")),
                    esc(d.logs.as_deref().unwrap_or("")),
                ),
                (Some(code), false) => esc(&t(l, &format!("deploy.code.{code}"))),
                (None, _) => d
                    .error
                    .as_deref()
                    .map_or_else(|| "-".to_owned(), esc),
            };
            let badge = if d.rollback_of.is_some() {
                format!(" ({})", esc(&t(l, "rollback.badge")))
            } else {
                String::new()
            };
            format!(
                "<tr><td>{}</td><td class=\"mono\">{}</td><td>{}{badge}</td><td>{why}</td></tr>",
                esc(&d.created_at),
                esc(short(&d.digest)),
                status_label(l, d.status),
            )
        })
        .collect();
    let hist = if history.is_empty() {
        format!("<p>{}</p>", esc(&t(l, "apps.detail.no_history")))
    } else {
        format!(
            "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>{rows}</tbody></table>",
            esc(&t(l, "apps.col.time")),
            esc(&t(l, "apps.col.digest")),
            esc(&t(l, "apps.col.status")),
            esc(&t(l, "apps.col.result")),
        )
    };
    let domains = super::domains::section(&st, &cx, &app, can_manage).await;
    let secrets = super::secrets::section(&st, &cx, &app, can_manage).await;
    let rollback = super::rollback::section(&st, &cx, &app, can_manage).await;
    let body = format!(
        "<h3>{}</h3><p><a href=\"/apps/{}/builds\">{}</a></p>{info}{deploy}{rollback}{secrets}{domains}<h3>{}</h3>{hist}",
        esc(&app.name),
        app.id,
        esc(&t(l, "builds.title")),
        esc(&t(l, "apps.detail.history")),
    );
    page(l, StatusCode::OK, "apps.title", &nav(&cx), &body)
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
    fn short_digest_is_prefix_plus_twelve() {
        assert_eq!(short(D), "sha256:0123456789ab");
        assert_eq!(short("x"), "x");
    }
}
