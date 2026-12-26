//! Projects with environments (staging, production, ...). A project groups apps; each app
//! sits in one environment. Secrets, env values and domains stay per app, so nothing crosses
//! environments unless someone copies it on purpose. A promotion deploys the image digest
//! that runs in one environment to the twin app (same project, same component, other
//! environment) without a rebuild. See docs/projects.md.

use crate::html;
use crate::web::markup::Markup;
use std::collections::HashMap;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, Begin};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::deploy::Digest;
use qalaa_core::i18n::t;
use qalaa_core::projects::store::{self as store_p, Assigned, Created};
use qalaa_core::projects::{self, Place, Source, Twin, valid_name};
use qalaa_core::store;
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::apps::app_pages::short;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::approvals::{self, Verdict};
use crate::web::deploys::deploy::{Job, refused, run_job};
use crate::web::html::{
    alert, anchored, err_if, esc, field_err, form, form_l, hidden, page, redirect, submit,
    submit_quiet,
};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct NameForm {
    name: String,
}

#[derive(Deserialize)]
pub struct AssignForm {
    app: String,
    environment: String,
    #[serde(default)]
    component: String,
}

#[derive(Deserialize)]
pub struct PromoteForm {
    target: String,
    key: String,
    /// The confirmation box on the promote button.
    #[serde(default)]
    confirm: String,
}

async fn render_list(
    st: &AppState,
    cx: &Ctx,
    can_manage: bool,
    status: StatusCode,
    error_key: Option<&str>,
    name: &str,
) -> Response {
    let l = cx.locale;
    let (list, counts) = match (
        store_p::list_projects(&st.pool).await,
        store_p::app_counts(&st.pool).await,
    ) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            return internal(l, format_args!("list projects failed: {e}"));
        }
    };
    let counts: HashMap<Uuid, i64> = counts.into_iter().collect();
    let mut body = Markup::default();
    if let Some(k) = error_key {
        body.push(alert(l, k));
    }
    body.push(html!("<p>{}</p>", esc(&t(l, "projects.intro"))));
    let rows: Markup = list
        .iter()
        .map(|p| {
            html!(
                "<tr><td><a href=\"/projects/{}\">{}</a></td><td>{}</td></tr>",
                p.id,
                esc(&p.name),
                counts.get(&p.id).copied().unwrap_or(0),
            )
        })
        .collect::<Markup>();
    body.push(html!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "projects.col.name")),
        esc(&t(l, "projects.col.apps")), rows = rows,
    ));
    if can_manage {
        let inner = html!(
            "{}{}",
            field_err(
                l,
                "projects.field.name",
                "name",
                "text",
                name,
                "required maxlength=\"30\" dir=\"ltr\" pattern=\"[a-z][a-z0-9\\-]*\"",
                err_if(
                    error_key,
                    &["projects.invalid.name", "projects.invalid.duplicate"]
                )
            ),
            submit(l, "projects.create"),
        );
        body.push(anchored(
            "add-project",
            &html!(
                "<h2>{}</h2>{}",
                esc(&t(l, "projects.create")),
                form_l(l, "/projects", &cx.csrf, &inner)
            ),
        ));
    }
    page(l, status, "projects.title", &nav(cx), &body)
}

pub async fn list_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewApps, "projects").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageApps);
    render_list(&st, &cx, can_manage, StatusCode::OK, None, "").await
}

pub async fn create_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<NameForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, "projects").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let name = f.name.trim();
    if !valid_name(name) {
        let s = StatusCode::UNPROCESSABLE_ENTITY;
        return render_list(&st, &cx, true, s, Some("projects.invalid.name"), name).await;
    }
    let id = Uuid::new_v4();
    match store_p::create_project(&st.pool, id, name).await {
        Ok(Created::Created) => {
            audit(
                &st,
                who(a),
                actions::PROJECT_CREATE,
                &format!("project:{id}"),
                Outcome::Success,
                serde_json::json!({ "name": name }),
            )
            .await;
            redirect(&format!("/projects/{id}"))
        }
        Ok(_) => {
            let s = StatusCode::CONFLICT;
            render_list(&st, &cx, true, s, Some("projects.invalid.duplicate"), name).await
        }
        Err(e) => internal(cx.locale, format_args!("create project failed: {e}")),
    }
}

async fn render_detail(
    st: &AppState,
    cx: &Ctx,
    can_manage: bool,
    status: StatusCode,
    error_key: Option<&str>,
    project: Uuid,
) -> Response {
    let l = cx.locale;
    let loaded = tokio::join!(
        store_p::get_project(&st.pool, project),
        store_p::list_environments(&st.pool, project),
        store_p::members(&st.pool, project),
        store_p::list_apps(&st.pool),
    );
    let (proj, envs, members, all_apps) = match loaded {
        (Ok(Some(p)), Ok(e), Ok(m), Ok(a)) => (p, e, m, a),
        (Ok(None), ..) => return not_found(l),
        (Err(e), ..) | (_, Err(e), ..) | (_, _, Err(e), _) | (.., Err(e)) => {
            return internal(l, format_args!("load project failed: {e}"));
        }
    };
    let env_name: HashMap<Uuid, &str> = envs.iter().map(|e| (e.id, e.name.as_str())).collect();
    let mut body = Markup::default();
    if let Some(k) = error_key {
        body.push(alert(l, k));
    }
    body.push(html!(
        "<h2>{}</h2><p><a href=\"/projects\">{}</a></p>",
        esc(&proj.name),
        esc(&t(l, "projects.back")),
    ));
    let env_list: Markup = envs
        .iter()
        .map(|e| html!("<li class=\"mono\">{}</li>", esc(&e.name)))
        .collect::<Markup>();
    body.push(html!(
        "<h3>{}</h3><ul>{env_list}</ul>",
        esc(&t(l, "projects.environments")),
        env_list = env_list
    ));
    let rows: Markup = members
        .iter()
        .map(|m| {
            let promote = if can_manage && m.running {
                envs.iter()
                    .filter(|e| e.id != m.environment_id)
                    .map(|e| promote_form(cx, m.app_id, e.id, &e.name))
                    .collect::<Markup>()
            } else {
                Markup::default()
            };
            html!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td><a href=\"/apps/{}\">{}</a></td><td>{}</td><td class=\"mono\">{}</td><td>{promote}</td></tr>",
                esc(&m.component),
                esc(env_name.get(&m.environment_id).copied().unwrap_or("-")),
                m.app_id,
                esc(&m.app_name),
                esc(&m.server_name),
                esc(short(&m.digest)), promote = promote,
            )
        })
        .collect::<Markup>();
    if members.is_empty() {
        body.push(html!("<p>{}</p>", esc(&t(l, "projects.no_apps"))));
    } else {
        body.push(html!(
            "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
            esc(&t(l, "projects.col.component")),
            esc(&t(l, "projects.col.environment")),
            esc(&t(l, "projects.col.app")),
            esc(&t(l, "apps.col.server")),
            esc(&t(l, "apps.col.digest")),
            esc(&t(l, "projects.col.promote")), rows = rows,
        ));
    }
    if can_manage {
        body.push(forms(cx, error_key, project, &envs, &all_apps));
    }
    page(l, status, "projects.title", &nav(cx), &body)
}

/// One promote button. Ticking the box is the confirmation; the server checks it again.
fn promote_form(cx: &Ctx, app: Uuid, target: Uuid, target_name: &str) -> Markup {
    let l = cx.locale;
    let inner = html!(
        "{}{}<label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required> {}</label>{}",
        hidden("target", &target.to_string()),
        hidden("key", &Uuid::new_v4().to_string()),
        esc(&t(l, "projects.promote.confirm").replace("{env}", target_name)),
        submit_quiet(l, "projects.promote"),
    );
    form(&format!("/apps/{app}/promote"), &cx.csrf, &inner)
}

fn forms(
    cx: &Ctx,
    error_key: Option<&str>,
    project: Uuid,
    envs: &[store_p::Environment],
    all_apps: &[(Uuid, String)],
) -> Markup {
    let l = cx.locale;
    let env_inner = html!(
        "{}{}",
        field_err(
            l,
            "projects.env.name",
            "name",
            "text",
            "",
            "required maxlength=\"30\" dir=\"ltr\" pattern=\"[a-z][a-z0-9\\-]*\"",
            err_if(
                error_key,
                &["projects.invalid.name", "projects.invalid.duplicate"]
            )
        ),
        submit(l, "projects.env.add"),
    );
    let env_opts: Markup = envs
        .iter()
        .map(|e| html!("<option value=\"{}\">{}</option>", e.id, esc(&e.name)))
        .collect::<Markup>();
    let app_opts: Markup = all_apps
        .iter()
        .map(|(id, name)| html!("<option value=\"{id}\">{}</option>", esc(name), id = id))
        .collect::<Markup>();
    let assign_inner = html!(
        "<p><label>{} <select name=\"app\" required>{app_opts}</select></label></p>\
         <p><label>{} <select name=\"environment\" required>{env_opts}</select></label></p>{}{}",
        esc(&t(l, "projects.assign.app")),
        esc(&t(l, "projects.assign.environment")),
        field_err(
            l,
            "projects.assign.component",
            "component",
            "text",
            "",
            "maxlength=\"30\" dir=\"ltr\"",
            err_if(
                error_key,
                &["projects.invalid.component", "projects.invalid.twin_taken"]
            )
        ),
        submit(l, "projects.assign.button"),
        app_opts = app_opts,
        env_opts = env_opts,
    );
    html!(
        "{}{}",
        anchored(
            "add-environment",
            &html!(
                "<h3>{}</h3>{}",
                esc(&t(l, "projects.env.add")),
                form_l(
                    l,
                    &format!("/projects/{project}/environments"),
                    &cx.csrf,
                    &env_inner
                )
            )
        ),
        anchored(
            "assign-app",
            &html!(
                "<h3>{}</h3><p>{}</p>{}",
                esc(&t(l, "projects.assign.title")),
                esc(&t(l, "projects.assign.help")),
                form_l(
                    l,
                    &format!("/projects/{project}/assign"),
                    &cx.csrf,
                    &assign_inner
                )
            )
        ),
    )
}

pub async fn detail_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewApps, &format!("project:{id}")).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageApps);
    render_detail(&st, &cx, can_manage, StatusCode::OK, None, id).await
}

pub async fn env_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<NameForm>,
) -> Response {
    let resource = format!("project:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let name = f.name.trim();
    if !valid_name(name) {
        let s = StatusCode::UNPROCESSABLE_ENTITY;
        return render_detail(&st, &cx, true, s, Some("projects.invalid.name"), id).await;
    }
    let env = Uuid::new_v4();
    match store_p::create_environment(&st.pool, id, env, name).await {
        Ok(Created::Created) => {
            audit(
                &st,
                who(a),
                actions::PROJECT_ENV_CREATE,
                &resource,
                Outcome::Success,
                serde_json::json!({ "environment": env, "name": name }),
            )
            .await;
            redirect(&format!("/projects/{id}"))
        }
        Ok(Created::NoProject) => not_found(cx.locale),
        Ok(Created::Duplicate) => {
            let s = StatusCode::CONFLICT;
            render_detail(&st, &cx, true, s, Some("projects.invalid.duplicate"), id).await
        }
        Err(e) => internal(cx.locale, format_args!("create environment failed: {e}")),
    }
}

pub async fn assign_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<AssignForm>,
) -> Response {
    let resource = format!("project:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (Ok(app), Ok(env)) = (
        Uuid::parse_str(f.app.trim()),
        Uuid::parse_str(f.environment.trim()),
    ) else {
        return not_found(cx.locale);
    };
    let component = f.component.trim();
    if !component.is_empty() && !valid_name(component) {
        let s = StatusCode::UNPROCESSABLE_ENTITY;
        return render_detail(&st, &cx, true, s, Some("projects.invalid.component"), id).await;
    }
    // The environment must belong to the project of the page, not to another one.
    match store_p::get_environment(&st.pool, env).await {
        Ok(Some(e)) if e.project_id == id => {}
        Ok(_) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get environment failed: {e}"));
        }
    }
    let comp = (!component.is_empty()).then_some(component);
    match store_p::assign(&st.pool, app, env, comp).await {
        Ok(Assigned::Done) => {
            audit(
                &st,
                who(a),
                actions::APP_ENV_SET,
                &format!("app:{app}"),
                Outcome::Success,
                serde_json::json!({ "project": id, "environment": env, "component": comp }),
            )
            .await;
            redirect(&format!("/projects/{id}"))
        }
        Ok(Assigned::Duplicate) => {
            let s = StatusCode::CONFLICT;
            render_detail(&st, &cx, true, s, Some("projects.invalid.twin_taken"), id).await
        }
        Ok(Assigned::NoApp | Assigned::NoEnvironment) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("assign app failed: {e}")),
    }
}

/// Deploys the digest running in app `id` to its twin in the target environment. The twin
/// must already exist: nothing is created here. The digest comes from the saved row of the
/// source app, never from the request.
/// `origin` with `more`'s fields added.
fn with(origin: &serde_json::Value, more: serde_json::Value) -> serde_json::Value {
    let mut all = origin.clone();
    if let (Some(all), serde_json::Value::Object(more)) = (all.as_object_mut(), more) {
        all.extend(more);
    }
    all
}

/// Deploys the source's image to the twin, once the target environment's rules allow it.
async fn promote(
    st: &AppState,
    cx: &Ctx,
    a: &crate::web::ctx::Authed,
    (twin, server): (apps::AppRecord, store::ServerRecord),
    digest: Digest,
    key: &str,
    origin: serde_json::Value,
) -> Response {
    let twin_id = twin.id;
    let resource = format!("app:{twin_id}");
    // The target environment's own approval and freeze rules apply to a promotion.
    match approvals::check(st, twin_id, &digest, a.info.user_id, who(a), false, key).await {
        Ok(Verdict::Go) => {}
        Ok(Verdict::OtherPending) => {
            return refused(cx, StatusCode::CONFLICT, "gate.other_pending");
        }
        Ok(Verdict::Frozen) => return refused(cx, StatusCode::CONFLICT, "gate.frozen"),
        Ok(Verdict::Pending(approval)) => {
            // The approval decides later, and its own events do not know where the image
            // came from, so the origin is recorded now.
            audit(
                st,
                who(a),
                actions::APP_PROMOTE,
                &resource,
                Outcome::Success,
                with(
                    &origin,
                    serde_json::json!({
                        "approval": approval, "digest": digest.as_str(), "awaiting_approval": true,
                    }),
                ),
            )
            .await;
            return redirect(&format!("/apps/{twin_id}"));
        }
        Err(e) => {
            return internal(cx.locale, format_args!("deploy rules check failed: {e}"));
        }
    }
    match apps::begin_deployment(&st.pool, twin_id, digest.as_str(), key, a.info.user_id).await {
        Ok(Begin::Started(dep)) => {
            audit(
                st,
                who(a),
                actions::APP_PROMOTE,
                &resource,
                Outcome::Success,
                with(
                    &origin,
                    serde_json::json!({ "deployment": dep, "digest": digest.as_str() }),
                ),
            )
            .await;
            // The usual start event too, so subscribers see a promotion like any deploy.
            audit(
                st,
                who(a),
                actions::DEPLOY_START,
                &resource,
                Outcome::Success,
                serde_json::json!({ "deployment": dep, "digest": digest.as_str() }),
            )
            .await;
            let job = Job {
                app: twin,
                server,
                dep,
                digest,
                actor: who(a),
                rollback_of: None,
            };
            st.tasks.clone().job("deploy", run_job(st.clone(), job));
            redirect(&format!("/apps/{twin_id}"))
        }
        Ok(Begin::Replay(_)) => redirect(&format!("/apps/{twin_id}")),
        Ok(Begin::KeyReuse) => refused(cx, StatusCode::CONFLICT, "deploy.key_reuse"),
        Ok(Begin::Busy) => refused(cx, StatusCode::CONFLICT, "deploy.busy"),
        Err(e) => internal(cx.locale, format_args!("begin promotion failed: {e}")),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the checks and refusals of one request, in order"
)]
pub async fn promote_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<PromoteForm>,
) -> Response {
    let source_resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &source_resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
    let (Ok(target_env), true) = (Uuid::parse_str(f.target.trim()), !f.confirm.is_empty()) else {
        return refused(&cx, unprocessable, "projects.promote.invalid");
    };
    let key = f.key.trim();
    if !(8..=128).contains(&key.len()) {
        return refused(&cx, unprocessable, "deploy.bad_key");
    }
    if let Some(r) = crate::web::deploys::deploy::redirect_managed(&st, cx.locale, id).await {
        return r;
    }
    let loaded = tokio::join!(
        apps::get_app(&st.pool, id),
        store_p::placement(&st.pool, id),
        store_p::get_environment(&st.pool, target_env),
    );
    let (src, place, target) = match loaded {
        (Ok(Some(s)), Ok(Some(p)), Ok(Some(t))) => (s, p, t),
        (Ok(_), Ok(_), Ok(_)) => return not_found(cx.locale),
        (Err(e), ..) | (_, Err(e), _) | (.., Err(e)) => {
            return internal(cx.locale, format_args!("load promotion failed: {e}"));
        }
    };
    let twin_row = match store_p::find_twin(&st.pool, target.id, &place.component).await {
        Ok(r) => r,
        Err(e) => {
            return internal(cx.locale, format_args!("find twin failed: {e}"));
        }
    };
    // A twin the user may not reach is the same as no twin: it is not named.
    let mut twin_row = twin_row.filter(|r| a.info.scope.allows(r.app_id));
    // A managed database is never a promotion target: the generic deploy would replace it.
    if let Some(r) = &twin_row {
        match qalaa_core::database::store::is_database(&st.pool, r.app_id).await {
            Ok(false) => {}
            Ok(true) => twin_row = None,
            Err(e) => {
                return internal(cx.locale, format_args!("database check failed: {e}"));
            }
        }
    }
    match store_p::deploy_in_flight(&st.pool, id).await {
        Ok(false) => {}
        Ok(true) => return refused(&cx, StatusCode::CONFLICT, "deploy.busy"),
        Err(e) => {
            return internal(cx.locale, format_args!("deployment check failed: {e}"));
        }
    }
    let verdict = projects::check_promote(
        &Source {
            place: place.place,
            running: src.current_container.is_some(),
            repo: &src.image_repo,
            digest: &src.pinned_digest,
        },
        Place {
            project: target.project_id,
            environment: target.id,
        },
        twin_row.as_ref().map(|r| Twin {
            repo: &r.repo,
            digest: &r.digest,
            running: r.running,
        }),
    );
    if let Err(refusal) = verdict {
        return refused(&cx, StatusCode::CONFLICT, refusal.key());
    }
    let Some(twin_row) = twin_row else {
        return not_found(cx.locale);
    };
    let Ok(digest) = Digest::parse(&src.pinned_digest) else {
        return internal(
            cx.locale,
            format_args!("saved digest of app {id} is not valid"),
        );
    };
    let twin_id = twin_row.app_id;
    let (twin, server) = match apps::get_app(&st.pool, twin_id).await {
        Ok(Some(app)) => match store::get_server(&st.pool, app.server_id).await {
            Ok(Some(s)) => (app, s),
            Ok(None) => return not_found(cx.locale),
            Err(e) => {
                return internal(cx.locale, format_args!("get server failed: {e}"));
            }
        },
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get app failed: {e}"));
        }
    };
    let origin = serde_json::json!({
        "from_app": id, "from_environment": place.environment_name,
        "to_environment": target.name,
    });
    promote(&st, &cx, a, (twin, server), digest, key, origin).await
}
