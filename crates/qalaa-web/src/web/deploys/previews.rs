//! Pull request previews. Two halves: the webhook side, called by `hooks.rs` after the
//! delivery's signature was verified (it opens no new unauthenticated path), and the
//! settings page of an app. A preview is an ordinary app of its own, named
//! `<app>-pr-<n>`, with its own container and its own domain `pr-<n>.<base>`; it builds
//! through the normal build queue at the pull request head and is removed when the pull
//! request closes. Everything in the webhook body is untrusted and is read by
//! `qalaa_core::previews` before it is used.

use crate::html;
use crate::web::markup::Markup;
use std::collections::HashMap;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord, DeployStatus};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::build::store::{self as builds, BuildConfig, Enqueued};
use qalaa_core::hook::GitHost;
use qalaa_core::i18n::t;
use qalaa_core::previews::{
    self, Created, NewPreview, PrAction, PrEvent, PreviewConfig, PreviewRow, Refusal,
};
use qalaa_core::proxy::apply as proxy_apply;
use qalaa_core::proxy::store as proxy_store;
use qalaa_core::role::Role;
use qalaa_core::runtime::Runtime;
use qalaa_core::store;
use qalaa_core::volumes::store as volumes_store;
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::domains::domain_pages::dns_points_to;
use crate::web::html::{
    alert, anchored, esc, field, form, form_l, named, page, redirect, submit, submit_danger,
    textarea, time,
};
use crate::web::state::AppState;

type Reply = (StatusCode, &'static str);

const PROXY_TIMEOUT: Duration = Duration::from_secs(60);
const REMOVE_RETRY: Duration = Duration::from_secs(60);

// ---- the webhook side ------------------------------------------------------

fn refused_reply(r: Refusal) -> Reply {
    (
        StatusCode::ACCEPTED,
        match r {
            Refusal::Disabled => "previews are off",
            Refusal::Fork => "pull requests from forks are not allowed",
            Refusal::Limit => "preview limit reached",
        },
    )
}

const SERVER_ERROR: Reply = (StatusCode::INTERNAL_SERVER_ERROR, "internal error");

/// Handles one verified pull request delivery of the app that owns `cfg`.
pub(in crate::web) async fn handle(
    st: &AppState,
    cfg: &BuildConfig,
    host: GitHost,
    body: &[u8],
    delivery: &str,
) -> Reply {
    let ev = match previews::parse_event(host, body) {
        Ok(Some(ev)) => ev,
        Ok(None) => return (StatusCode::ACCEPTED, "action ignored"),
        Err(_) => return (StatusCode::BAD_REQUEST, "bad payload"),
    };
    let loaded = tokio::try_join!(
        previews::get_config(&st.pool, cfg.app_id),
        previews::get_by_pr(&st.pool, cfg.app_id, ev.number),
    );
    let (pc, existing) = match loaded {
        Ok((pc, existing)) => (pc.unwrap_or_default(), existing),
        Err(e) => {
            tracing::error!("previews: load failed: {e}");
            return SERVER_ERROR;
        }
    };
    if ev.action == PrAction::Close {
        // Closing works even when previews were switched off meanwhile.
        return match existing {
            Some(p) => remove(st, cfg.app_id, &p, None, true).await,
            None => (StatusCode::ACCEPTED, "no preview"),
        };
    }
    if let Err(r) = previews::decide(&pc, ev.fork, existing.is_some(), 0) {
        return refuse(st, cfg.app_id, &ev, r).await;
    }
    publish(st, cfg, host, &pc, &ev, existing, delivery).await
}

/// Records why a preview was not made. The refusal is the whole outcome: nothing else is
/// stopped or removed to make room.
async fn refuse(st: &AppState, parent: Uuid, ev: &PrEvent, r: Refusal) -> Reply {
    if r != Refusal::Disabled {
        audit(
            st,
            None,
            actions::PREVIEW_REFUSED,
            &format!("app:{parent}"),
            Outcome::Denied,
            serde_json::json!({ "pr": ev.number, "reason": r.code(), "fork": ev.fork }),
        )
        .await;
    }
    refused_reply(r)
}

#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the steps of one operation, each failure handled where it happens"
)]
async fn publish(
    st: &AppState,
    cfg: &BuildConfig,
    host: GitHost,
    pc: &PreviewConfig,
    ev: &PrEvent,
    existing: Option<PreviewRow>,
    delivery: &str,
) -> Reply {
    let parent = cfg.app_id;
    let Some(head) = &ev.head else {
        return (StatusCode::BAD_REQUEST, "bad payload");
    };
    let (app, server) = match load_parent(st, parent).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let env = match apps::open_env(&st.vault, parent, &app.env_enc) {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("previews: cannot open the env of app {parent}: {e}");
            return SERVER_ERROR;
        }
    };
    let selected = previews::select_secrets(&env, &pc.secret_names);
    let names: Vec<&str> = selected.iter().map(|(k, _)| k.as_str()).collect();
    let resource = format!("app:{parent}");
    let sha = head.sha.as_str();

    let (preview_app, action, host_name) = if let Some(p) = existing {
        let sealed = match apps::seal_env(&st.vault, p.preview_app_id, &selected) {
            Ok(s) => s,
            Err(_) => return SERVER_ERROR,
        };
        match previews::refresh(
            &st.pool,
            p.preview_app_id,
            sha,
            head.branch.as_str(),
            &sealed,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => return (StatusCode::ACCEPTED, "no preview"),
            Err(e) => {
                tracing::error!("previews: refresh failed: {e}");
                return SERVER_ERROR;
            }
        }
        (p.preview_app_id, actions::PREVIEW_REDEPLOY, p.host)
    } else {
        let Some(name) = previews::preview_name(&app.name, ev.number) else {
            return refuse_other(
                st,
                &resource,
                ev,
                "name_too_long",
                "the app name is too long",
            )
            .await;
        };
        let Ok(hostname) = previews::preview_host(&pc.base_domain, ev.number) else {
            return refuse_other(
                st,
                &resource,
                ev,
                "bad_base",
                "the base domain is not valid",
            )
            .await;
        };
        let id = Uuid::new_v4();
        let Ok(env_enc) = apps::seal_env(&st.vault, id, &selected) else {
            return SERVER_ERROR;
        };
        // The deploy key is sealed to its app, so the preview gets its own sealed copy.
        let key_enc = match &cfg.deploy_key_enc {
            Some(sealed) => match builds::open_deploy_key(&st.vault, parent, sealed)
                .and_then(|k| builds::seal_deploy_key(&st.vault, id, k.expose()))
            {
                Ok(b) => Some(b),
                Err(_) => return SERVER_ERROR,
            },
            None => None,
        };
        let fetch_ref = previews::pull_ref(host, ev.number);
        let created = previews::create(
            &st.pool,
            &NewPreview {
                app_id: id,
                domain_id: Uuid::new_v4(),
                parent,
                name: name.as_str(),
                number: ev.number,
                host: hostname.as_str(),
                sha,
                branch: head.branch.as_str(),
                fetch_ref: &fetch_ref,
                fork: ev.fork,
                env_enc: &env_enc,
                deploy_key_enc: key_enc.as_deref(),
            },
        )
        .await;
        match created {
            Ok(Created::Done) => {}
            Ok(Created::Refused(r)) => return refuse(st, parent, ev, r).await,
            Ok(Created::Taken) => {
                return refuse_other(st, &resource, ev, "taken", "the name or address is taken")
                    .await;
            }
            Ok(Created::Deleting) => {
                return refuse_other(
                    st,
                    &resource,
                    ev,
                    "app_deleting",
                    "the app is being deleted",
                )
                .await;
            }
            Ok(Created::NoBuildSettings) => {
                return refuse_other(st, &resource, ev, "no_build_settings", "no build settings")
                    .await;
            }
            Err(e) => {
                tracing::error!("previews: create failed: {e}");
                return SERVER_ERROR;
            }
        }
        (id, actions::PREVIEW_CREATE, hostname.as_str().to_owned())
    };

    // The host answers only once its DNS points at the server; a wildcard record does it
    // for every preview. A failed check is tried again at the next push.
    verify_domains(st, preview_app, &server.host).await;
    audit(
        st,
        None,
        action,
        &resource,
        Outcome::Success,
        serde_json::json!({
            "pr": ev.number, "preview_app": preview_app, "host": host_name,
            "commit": sha, "fork": ev.fork, "secrets": names,
        }),
    )
    .await;
    match builds::enqueue(&st.pool, preview_app, sha, "webhook", delivery, None).await {
        Ok(Enqueued::Queued(id)) => {
            audit(
                st,
                None,
                actions::BUILD_ENQUEUE,
                &format!("app:{preview_app}"),
                Outcome::Success,
                serde_json::json!({ "build": id, "commit": sha, "source": "preview", "pr": ev.number }),
            )
            .await;
            crate::web::deploys::hooks::supersede(st, preview_app, id).await;
            st.wake.build.notify_one();
            (StatusCode::ACCEPTED, "queued")
        }
        Ok(Enqueued::Replay(_)) => (StatusCode::OK, "replay"),
        Ok(Enqueued::Full) => (StatusCode::TOO_MANY_REQUESTS, "build queue is full"),
        Err(e) => {
            tracing::error!("previews: enqueue failed: {e}");
            SERVER_ERROR
        }
    }
}

async fn refuse_other(
    st: &AppState,
    resource: &str,
    ev: &PrEvent,
    reason: &'static str,
    text: &'static str,
) -> Reply {
    audit(
        st,
        None,
        actions::PREVIEW_REFUSED,
        resource,
        Outcome::Denied,
        serde_json::json!({ "pr": ev.number, "reason": reason }),
    )
    .await;
    (StatusCode::ACCEPTED, text)
}

async fn load_parent(
    st: &AppState,
    parent: Uuid,
) -> Result<(AppRecord, store::ServerRecord), Reply> {
    let app = match apps::get_app(&st.pool, parent).await {
        Ok(Some(a)) => a,
        Ok(None) => return Err((StatusCode::NOT_FOUND, "no such app")),
        Err(e) => {
            tracing::error!("previews: get app failed: {e}");
            return Err(SERVER_ERROR);
        }
    };
    match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => Ok((app, s)),
        Ok(None) => Err((StatusCode::NOT_FOUND, "no such server")),
        Err(e) => {
            tracing::error!("previews: get server failed: {e}");
            Err(SERVER_ERROR)
        }
    }
}

async fn verify_domains(st: &AppState, preview_app: Uuid, server_host: &str) {
    let rows = match proxy_store::list_domains(&st.pool, preview_app).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("previews: domains not read: {e}");
            return;
        }
    };
    for d in rows.iter().filter(|d| !d.verified) {
        if dns_points_to(&d.hostname, server_host).await
            && let Err(e) = proxy_store::set_verified(&st.pool, preview_app, d.id).await
        {
            tracing::error!("previews: set verified failed: {e}");
        }
    }
}

/// Stops and removes the preview's container and route and deletes its app (its domain,
/// builds and row here go with it). The preview is marked first, so a removal that cannot
/// finish is retried. `report` audits a failure; the retries do not, to keep the log small.
#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the steps of one operation, each failure handled where it happens"
)]
async fn remove(
    st: &AppState,
    parent: Uuid,
    p: &PreviewRow,
    actor: Option<(Uuid, Role)>,
    report: bool,
) -> Reply {
    let resource = format!("app:{parent}");
    let detail = serde_json::json!({
        "pr": p.pr_number, "preview_app": p.preview_app_id, "host": p.host,
    });
    if let Err(e) = previews::mark_closing(&st.pool, p.preview_app_id).await {
        tracing::error!("previews: {} not marked for removal: {e}", p.preview_app_id);
        return SERVER_ERROR;
    }
    let failed = async |why: &'static str| {
        if report {
            let mut d = detail.clone();
            d["why"] = why.into();
            let outcome = Outcome::Failure;
            audit(st, actor, actions::PREVIEW_REMOVE, &resource, outcome, d).await;
        }
    };
    let (app, server) = match load_parent(st, p.preview_app_id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let docker = st.docker(&server);
    // A running deploy would start a container again, so nothing is touched until it ends.
    match apps::list_deployments(&st.pool, app.id, 1).await {
        Ok(d)
            if d.first().is_some_and(|d| {
                matches!(d.status, DeployStatus::Pending | DeployStatus::Running)
            }) =>
        {
            failed("busy").await;
            return (StatusCode::CONFLICT, "preview is busy");
        }
        Ok(_) => {}
        Err(e) => {
            tracing::error!("previews: deployments not read: {e}");
            failed("database").await;
            return SERVER_ERROR;
        }
    }
    if let Some(c) = &app.current_container
        && let Err(e) = docker.remove(c).await
    {
        tracing::error!("previews: container of {} not removed: {e}", app.name);
        failed("container").await;
        return (StatusCode::BAD_GATEWAY, "removal failed");
    }
    // Conditional on the container and on no running deploy, like any app deletion.
    let mut ending = match crate::web::monitoring::monitor_worker::retire_scoped(st, app.id).await {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("monitoring: alerts not ended before a delete: {e}");
            failed("alerts").await;
            return (StatusCode::INTERNAL_SERVER_ERROR, "removal failed");
        }
    };
    // Nobody is asked here, so the records stay.
    if let Err(e) = qalaa_core::backup::records::keep_records(&mut *ending.tx, app.id).await {
        tracing::error!("previews: backup records not kept: {e}");
        failed("database").await;
        return SERVER_ERROR;
    }
    match volumes_store::delete_app(&mut *ending.tx, app.id, app.current_container.as_deref()).await
    {
        Ok(true) => {
            if let Err(e) = ending.commit(st).await {
                tracing::error!("previews: app row not deleted: {e}");
                failed("database").await;
                return SERVER_ERROR;
            }
        }
        Ok(false) => {
            failed("busy").await;
            return (StatusCode::CONFLICT, "preview is busy");
        }
        Err(e) => {
            tracing::error!("previews: app row not deleted: {e}");
            failed("database").await;
            return SERVER_ERROR;
        }
    }
    // The routes are rebuilt from the database, which no longer has this host.
    let routes = {
        let _one_at_a_time = st.proxy_locks.lock(server.id).await;
        tokio::time::timeout(
            PROXY_TIMEOUT,
            proxy_apply::apply(&st.pool, &docker, server.id, &HashMap::new()),
        )
        .await
    };
    let routed = matches!(routes, Ok(Ok(_)));
    if !routed {
        tracing::error!(
            "previews: routes of server {} not updated: {routes:?}",
            server.name
        );
    }
    let mut d = detail.clone();
    let word = if routed { "updated" } else { "failed" };
    d["routes"] = word.into();
    audit(
        st,
        actor,
        actions::PREVIEW_REMOVE,
        &resource,
        Outcome::Success,
        d,
    )
    .await;
    if routed {
        (StatusCode::OK, "removed")
    } else {
        (StatusCode::ACCEPTED, "removed, routes not updated")
    }
}

/// Removes every preview whose removal did not finish.
pub(in crate::web) async fn remove_closing(st: &AppState) {
    match previews::list_closing(&st.pool).await {
        Ok(rows) => {
            for (parent, p) in rows {
                remove(st, parent, &p, None, false).await;
            }
        }
        Err(e) => tracing::error!("previews: pending removals not read: {e}"),
    }
}

pub(in crate::web) async fn retry_removals(st: AppState) {
    loop {
        tokio::time::sleep(REMOVE_RETRY).await;
        remove_closing(&st).await;
    }
}

pub async fn remove_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path((id, number)): Path<(Uuid, u32)>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, &format!("app:{id}")).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match previews::get_by_pr(&st.pool, id, number).await {
        Ok(Some(p)) => {
            // A removal that cannot finish now stays on the page, marked, and is retried.
            remove(&st, id, &p, who(a), true).await;
            redirect(&format!("/apps/{id}/previews"))
        }
        Ok(None) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("previews: load failed: {e}")),
    }
}

// ---- the settings page -----------------------------------------------------

#[derive(Deserialize)]
pub struct SettingsForm {
    /// A checkbox: present only when ticked.
    enabled: Option<String>,
    #[serde(default)]
    base: String,
    #[serde(default)]
    max: String,
    allow_forks: Option<String>,
    #[serde(default)]
    secrets: String,
}

/// What the form shows: the stored settings, or the refused input again.
struct Shown {
    enabled: bool,
    base: String,
    max: String,
    allow_forks: bool,
    secrets: String,
}

impl Shown {
    fn stored(c: &PreviewConfig) -> Self {
        Self {
            enabled: c.enabled,
            base: c.base_domain.clone(),
            max: c.max_previews.to_string(),
            allow_forks: c.allow_forks,
            secrets: c.secret_names.join("\n"),
        }
    }

    fn from_form(f: &SettingsForm) -> Self {
        Self {
            enabled: f.enabled.is_some(),
            base: f.base.clone(),
            max: f.max.clone(),
            allow_forks: f.allow_forks.is_some(),
            secrets: f.secrets.clone(),
        }
    }
}

fn checkbox(name: &'static str, on: bool, label: &str) -> Markup {
    html!(
        "<p><label><input type=\"checkbox\" name=\"{name}\" value=\"1\"{}> {}</label></p>",
        if on { " checked" } else { "" },
        esc(label),
        name = name
    )
}

#[expect(clippy::too_many_lines, reason = "one page, built top to bottom")]
async fn render(
    st: &AppState,
    cx: &Ctx,
    app: &AppRecord,
    can_manage: bool,
    status: StatusCode,
    error_key: Option<&str>,
    shown: Option<&SettingsForm>,
) -> Response {
    let l = cx.locale;
    let (cfg, rows) = match tokio::try_join!(
        previews::get_config(&st.pool, app.id),
        previews::list(&st.pool, app.id)
    ) {
        Ok((c, r)) => (c.unwrap_or_default(), r),
        Err(e) => {
            return internal(
                l,
                format_args!("previews page of app {} failed: {e}", app.id),
            );
        }
    };
    let mut body = html!(
        "<h2>{}</h2><p>{}</p><p>{}</p>",
        esc(&app.name),
        esc(&t(l, "previews.intro")),
        esc(&t(l, "previews.hint.events")),
    );
    if let Some(k) = error_key {
        body.push(alert(l, k));
    }
    if can_manage {
        let v = shown.map_or_else(|| Shown::stored(&cfg), Shown::from_form);
        let inner = html!(
            "{}{}<p>{}</p>{}{}<p>{}</p>{}<p>{}</p>{}",
            checkbox("enabled", v.enabled, &t(l, "previews.field.enabled")),
            field(
                l,
                "previews.field.base",
                "base",
                "text",
                &v.base,
                "dir=\"ltr\" maxlength=\"240\""
            ),
            esc(&t(l, "previews.hint.base")),
            field(
                l,
                "previews.field.max",
                "max",
                "number",
                &v.max,
                "min=\"1\" max=\"10\""
            ),
            checkbox("allow_forks", v.allow_forks, &t(l, "previews.field.forks")),
            esc(&t(l, "previews.hint.forks")),
            textarea(
                l,
                "previews.field.secrets",
                "secrets",
                &v.secrets,
                "dir=\"ltr\" rows=\"4\""
            ),
            esc(&t(l, "previews.hint.secrets")),
            submit(l, "previews.save"),
        );
        body.push(anchored(
            "preview-settings",
            &form_l(
                l,
                &format!("/apps/{}/previews/settings", app.id),
                &cx.csrf,
                &inner,
            ),
        ));
    } else {
        let state = if cfg.enabled {
            "previews.on"
        } else {
            "previews.off"
        };
        body.push(html!("<p>{}</p>", esc(&t(l, state))));
    }
    body.push(html!("<h2>{}</h2>", esc(&t(l, "previews.list.title"))));
    if rows.is_empty() {
        body.push(html!("<p>{}</p>", esc(&t(l, "previews.none"))));
    } else {
        let trs: Markup = rows
            .iter()
            .map(|p| {
                let mut last = Markup::default();
                if p.closing {
                    last.push(html!("<p>{}</p>", esc(&t(l, "previews.closing"))));
                }
                if can_manage {
                    let action = format!("/apps/{}/previews/{}/remove", app.id, p.pr_number);
                    last.push(form(
                        &action,
                        &cx.csrf,
                        &named(submit_danger(l, "previews.remove"), &format!("#{}", p.pr_number)),
                    ));
                }
                html!(
                    "<tr><td><a href=\"/apps/{}\">#{}</a></td><td class=\"mono\" dir=\"ltr\">{}</td>\
                     <td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}{last}</td></tr>",
                    p.preview_app_id,
                    p.pr_number,
                    esc(&p.host),
                    esc(p.head_sha.get(..12).unwrap_or(&p.head_sha)),
                    esc(&p.head_branch),
                    time(&p.updated), last = last,
                )
            })
            .collect::<Markup>();
        body.push(html!(
            "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{trs}</tbody></table>",
            esc(&t(l, "previews.col.pr")),
            esc(&t(l, "previews.col.host")),
            esc(&t(l, "builds.col.commit")),
            esc(&t(l, "previews.col.branch")),
            esc(&t(l, "previews.col.updated")), trs = trs,
        ));
    }
    page(l, status, "previews.title", &nav(cx), &body)
}

async fn load_app(st: &AppState, cx: &Ctx, id: Uuid) -> Result<AppRecord, Response> {
    match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => Ok(app),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(cx.locale, format_args!("get app failed: {e}"))),
    }
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewApps, &format!("app:{id}")).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let app = match load_app(&st, &cx, id).await {
        Ok(app) => app,
        Err(r) => return r,
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageApps);
    render(&st, &cx, &app, can_manage, StatusCode::OK, None, None).await
}

pub async fn settings_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<SettingsForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let app = match load_app(&st, &cx, id).await {
        Ok(app) => app,
        Err(r) => return r,
    };
    let c = match previews::parse_settings(
        f.enabled.is_some(),
        &f.base,
        &f.max,
        f.allow_forks.is_some(),
        &f.secrets,
    ) {
        Ok(c) => c,
        Err(k) => {
            return render(
                &st,
                &cx,
                &app,
                true,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(k),
                Some(&f),
            )
            .await;
        }
    };
    match previews::save_config(&st.pool, id, &c).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::PREVIEW_SET,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "enabled": c.enabled, "base_domain": c.base_domain,
                    "max_previews": c.max_previews, "allow_forks": c.allow_forks,
                    "secrets": c.secret_names,
                }),
            )
            .await;
            redirect(&format!("/apps/{id}/previews"))
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("save preview settings failed: {e}")),
    }
}
