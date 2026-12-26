//! Gradual rollout: the new container takes a share of the requests while the old one
//! keeps the rest, until it is promoted (all requests, old one removed) or aborted (all
//! requests back to the old one, new one removed). The deploy job starts it.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord, Finish};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::deploy::Digest;
use qalaa_core::deploy::flow::Timing;
use qalaa_core::deploy::gate_store as deploy_gate_store;
use qalaa_core::deploy::rollout_store::{self as rollout_store, Rollout};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::proxy::external::ReverseProxy;
use qalaa_core::proxy::store as proxy_store;
use qalaa_core::runtime::Runtime;
use qalaa_core::store;
use qalaa_ssh::SshDocker;
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::apps::app_pages::short;
use crate::web::common::{audit, authorize, internal, not_found, who};
use crate::web::ctx::{Authed, Ctx};
use crate::web::deploys::autorollback;
use crate::web::deploys::deploy::{
    Job, UNRESTORED, apply_routes, reapply, reapply_confirmed, refused,
};
use crate::web::html::{app_done, esc, form, submit, submit_danger};
use crate::web::state::AppState;

/// The shares offered on the page.
const SHARES: [u8; 5] = [5, 10, 25, 50, 75];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::web) struct Share {
    percent: u8,
    sticky: bool,
}

fn parse_percent(s: &str) -> Option<u8> {
    s.trim().parse().ok().filter(|p| (1..=99).contains(p))
}

/// What the deploy form asked for, refused when a share of the requests would mean
/// nothing: no version running, no domain, a proxy that cannot split, or a deploy that
/// waits for approval (the share is not kept with the request).
pub(in crate::web) async fn asked(
    st: &AppState,
    cx: &Ctx,
    app: &AppRecord,
    share: &str,
    sticky: bool,
) -> Result<Option<Share>, Response> {
    if share.trim().is_empty() {
        return Ok(None);
    }
    let no = |key| Err(refused(cx, StatusCode::CONFLICT, key));
    let Some(percent) = parse_percent(share) else {
        return no("rollout.invalid");
    };
    let broken = |e: sqlx::Error| {
        internal(
            cx.locale,
            format_args!("rollout checks of app {} failed: {e}", app.id),
        )
    };
    if app.current_container.is_none() {
        return no("rollout.nothing_running");
    }
    let domains = proxy_store::list_domains(&st.pool, app.id)
        .await
        .map_err(broken)?;
    if !domains.iter().any(|d| d.verified) {
        return no("rollout.no_domain");
    }
    let (mode, _) = proxy_store::server_proxy_mode(&st.pool, app.server_id)
        .await
        .map_err(broken)?;
    if mode != ReverseProxy::Qalaa {
        return no("rollout.external_proxy");
    }
    let policy = deploy_gate_store::get_policy(&st.pool, app.id)
        .await
        .map_err(broken)?;
    if policy.require_approval {
        return no("rollout.needs_approval");
    }
    Ok(Some(Share { percent, sticky }))
}

/// Called by the deploy once the new container is healthy. The error is the audit label and
/// the reason; then no row is left and the deploy removes the new container.
pub(in crate::web) async fn start<R: Runtime>(
    st: &AppState,
    docker: &R,
    job: &Job,
    container: &str,
    share: Share,
) -> Result<String, (&'static str, String)> {
    let app = job.app.id;
    let row = Rollout {
        app,
        deployment: job.dep,
        container: container.to_owned(),
        digest: job.digest.as_str().to_owned(),
        percent: share.percent,
        sticky: share.sticky,
    };
    rollout_store::insert(&st.pool, &row)
        .await
        .map_err(|e| ("failed", format!("the rollout could not be recorded: {e}")))?;
    match reapply_confirmed(st, docker, job.app.server_id).await {
        Ok(applied) => {
            audit(
                st,
                job.actor,
                actions::ROLLOUT_START,
                &format!("app:{app}"),
                Outcome::Success,
                serde_json::json!({ "deployment": job.dep, "percent": share.percent, "sticky": share.sticky }),
            )
            .await;
            Ok(applied)
        }
        Err(e) => {
            if let Err(db) = rollout_store::take(&st.pool, app).await {
                tracing::error!(%app, "failed rollout not removed: {db}");
            }
            // The file with the split must not stay: an old proxy would reject every
            // later change of this server's routes with it.
            if let Err((_, why)) = reapply(st, docker, job.app.server_id).await {
                tracing::error!(%app, "routes without the rollout not applied: {why}");
                return Err((UNRESTORED, format!("{}; {why}", e.1)));
            }
            Err(e)
        }
    }
}

fn select(l: Locale, first: Option<&str>) -> Markup {
    let none = first
        .map(|key| html!("<option value=\"\">{}</option>", esc(&t(l, key))))
        .unwrap_or_default();
    let options: Markup = SHARES
        .iter()
        .map(|p| html!("<option value=\"{p}\">{p}%</option>", p = p))
        .collect::<Markup>();
    html!(
        "<p><label>{}<br><select name=\"share\">{none}{options}</select></label></p>",
        esc(&t(l, "rollout.share")),
        none = none,
        options = options
    )
}

/// The optional fields of the deploy form.
pub(in crate::web) fn deploy_fields(l: Locale) -> Markup {
    html!(
        "{}<p><label><input type=\"checkbox\" name=\"sticky\" value=\"yes\"> {}</label></p><p>{}</p>",
        select(l, Some("rollout.all_at_once")),
        esc(&t(l, "rollout.sticky")),
        esc(&t(l, "rollout.hint")),
    )
}

/// Shown on the app page while a rollout is open.
pub(in crate::web) async fn section(
    st: &AppState,
    cx: &Ctx,
    app: &AppRecord,
    can_manage: bool,
) -> Markup {
    let l = cx.locale;
    let title = esc(&t(l, "rollout.title"));
    let r = match rollout_store::get(&st.pool, app.id).await {
        Ok(Some(r)) => r,
        Ok(None) => return Markup::default(),
        Err(e) => {
            tracing::error!("rollout of app {} unreadable: {e}", app.id);
            return html!(
                "<h2>{title}</h2>{}",
                crate::web::html::alert(l, "rollout.error"),
                title = title
            );
        }
    };
    let now = html!(
        "<p>{}: <strong>{}%</strong> <span class=\"mono\" dir=\"ltr\">{}</span></p>",
        esc(&t(l, "rollout.now")),
        r.percent,
        esc(short(&r.digest)),
    );
    let actions = if can_manage {
        let at = |what: &str| format!("/apps/{}/rollout/{what}", app.id);
        html!(
            "{}{}{}",
            form(
                &at("share"),
                &cx.csrf,
                &html!("{}{}", select(l, None), submit(l, "rollout.change")),
            ),
            form(&at("promote"), &cx.csrf, &submit(l, "rollout.promote")),
            form(&at("abort"), &cx.csrf, &submit_danger(l, "rollout.abort")),
        )
    } else {
        Markup::default()
    };
    html!(
        "<h2>{title}</h2>{now}{actions}",
        title = title,
        now = now,
        actions = actions
    )
}

async fn admit<'a>(
    st: &AppState,
    cx: &'a Ctx,
    id: Uuid,
) -> Result<(&'a Authed, AppRecord), Response> {
    let a = authorize(st, cx, Action::ManageApps, &format!("app:{id}")).await?;
    if !a.info.scope.allows(id) {
        return Err(not_found(cx.locale));
    }
    match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => Ok((a, app)),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(cx.locale, format_args!("get app failed: {e}"))),
    }
}

async fn server_docker(st: &AppState, cx: &Ctx, app: &AppRecord) -> Result<SshDocker, Response> {
    match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => Ok(st.docker(&s)),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(cx.locale, format_args!("get server failed: {e}"))),
    }
}

async fn record(
    st: &AppState,
    a: &Authed,
    action: &str,
    app: Uuid,
    ok: bool,
    detail: serde_json::Value,
) {
    let outcome = if ok {
        Outcome::Success
    } else {
        Outcome::Failure
    };
    audit(st, who(a), action, &format!("app:{app}"), outcome, detail).await;
}

#[derive(Deserialize)]
pub struct ShareForm {
    share: String,
}

pub async fn share_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<ShareForm>,
) -> Response {
    let (a, app) = match admit(&st, &cx, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let Some(percent) = parse_percent(&f.share) else {
        return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, "rollout.invalid");
    };
    let docker = match server_docker(&st, &cx, &app).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let before = match rollout_store::get(&st.pool, id).await {
        Ok(Some(r)) => r.percent,
        Ok(None) => return refused(&cx, StatusCode::CONFLICT, "rollout.gone"),
        Err(e) => {
            return internal(cx.locale, format_args!("rollout unreadable: {e}"));
        }
    };
    match rollout_store::set_percent(&st.pool, id, percent).await {
        Ok(true) => {}
        Ok(false) => return refused(&cx, StatusCode::CONFLICT, "rollout.gone"),
        Err(e) => {
            return internal(cx.locale, format_args!("rollout share not saved: {e}"));
        }
    }
    let done = reapply_confirmed(&st, &docker, app.server_id).await;
    let detail = serde_json::json!({ "from": before, "percent": percent });
    record(&st, a, actions::ROLLOUT_STEP, id, done.is_ok(), detail).await;
    if let Err((label, why)) = done {
        tracing::error!(app = %id, "rollout share not applied: {why}");
        if let Err(e) = rollout_store::set_percent(&st.pool, id, before).await {
            tracing::error!(app = %id, "rollout share not put back: {e}");
        }
        let key = if label == "not_loaded" {
            "rollout.proxy_too_old"
        } else {
            "rollout.proxy_failed"
        };
        return refused(&cx, StatusCode::BAD_GATEWAY, key);
    }
    app_done(id, "share_saved")
}

/// Takes the rollout for a promote or an abort.
async fn claim(st: &AppState, cx: &Ctx, app: Uuid) -> Result<Rollout, Response> {
    match rollout_store::take(&st.pool, app).await {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err(refused(cx, StatusCode::CONFLICT, "rollout.gone")),
        Err(e) => Err(internal(
            cx.locale,
            format_args!("rollout not claimed: {e}"),
        )),
    }
}

/// The proxy did not change, so the rollout stays open.
async fn put_back(st: &AppState, cx: &Ctx, r: &Rollout, why: &str) -> Response {
    tracing::error!(app = %r.app, "rollout routes not applied: {why}");
    if let Err(e) = rollout_store::insert(&st.pool, r).await {
        tracing::error!(app = %r.app, "rollout not put back: {e}");
    }
    refused(cx, StatusCode::BAD_GATEWAY, "rollout.proxy_failed")
}

/// Ends the deployment of the rollout.
async fn finish(st: &AppState, r: &Rollout, succeeded: bool) {
    let f = Finish {
        id: r.deployment,
        app: r.app,
        digest: &r.digest,
        container: &r.container,
        error_code: (!succeeded).then_some("rollout_aborted"),
        error: None,
        logs: None,
    };
    let done = apps::finish_deployment(&st.pool, &f, succeeded).await;
    if !matches!(done, Ok(true)) {
        tracing::error!(app = %r.app, result = ?done, "rollout result not recorded");
    }
}

/// Stops and removes the version that no longer gets requests, after the proxy had time to
/// reload. A failure is only logged: the routes have already moved.
async fn retire<R: Runtime>(docker: &R, app: Uuid, container: &str) {
    tokio::time::sleep(Timing::default().settle).await;
    let gone = match docker.stop(container).await {
        Ok(()) => docker.remove(container).await,
        Err(e) => Err(e),
    };
    if let Err(e) = gone {
        tracing::error!(%app, container, "container not removed after the rollout: {e}");
    }
}

pub async fn promote_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let (a, app) = match admit(&st, &cx, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let docker = match server_docker(&st, &cx, &app).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let r = match claim(&st, &cx, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let detail = serde_json::json!({ "deployment": r.deployment, "digest": r.digest });
    if let Err((_, why)) = apply_routes(&st, &docker, id, app.server_id, &r.container).await {
        record(&st, a, actions::ROLLOUT_PROMOTE, id, false, detail).await;
        return put_back(&st, &cx, &r, &why).await;
    }
    finish(&st, &r, true).await;
    record(&st, a, actions::ROLLOUT_PROMOTE, id, true, detail).await;
    if let Some(old) = app
        .current_container
        .as_deref()
        .filter(|c| *c != r.container)
    {
        retire(&docker, id, old).await;
    }
    if let Ok(digest) = Digest::parse(&r.digest) {
        autorollback::watch_after_deploy(&st, id, r.deployment, &digest, &r.container);
    }
    app_done(id, "promoted")
}

pub async fn abort_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let (a, app) = match admit(&st, &cx, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let docker = match server_docker(&st, &cx, &app).await {
        Ok(d) => d,
        Err(r) => return r,
    };
    let r = match claim(&st, &cx, id).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    let detail = serde_json::json!({ "deployment": r.deployment, "digest": r.digest });
    if let Err((_, why)) = reapply(&st, &docker, app.server_id).await {
        record(&st, a, actions::ROLLOUT_ABORT, id, false, detail).await;
        return put_back(&st, &cx, &r, &why).await;
    }
    finish(&st, &r, false).await;
    record(&st, a, actions::ROLLOUT_ABORT, id, true, detail).await;
    retire(&docker, id, &r.container).await;
    app_done(id, "aborted")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_is_one_to_ninety_nine() {
        assert_eq!(parse_percent(" 10 "), Some(10));
        for bad in ["0", "100", "-1", "ten", ""] {
            assert_eq!(parse_percent(bad), None, "{bad}");
        }
    }
}
