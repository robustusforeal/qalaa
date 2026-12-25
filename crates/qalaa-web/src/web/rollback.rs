//! Rollback: run a digest an earlier deploy already proved good. It is a new deployment
//! row marked as a rollback and goes through the same job as a deploy: the same per-app
//! exclusion, the same idempotency key, and the same pull, start, health check, proxy
//! switch and stop of the old container. Nothing is rebuilt and git is never touched.

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord, Begin, DeploymentRow};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::auth::token::new_token;
use qalaa_core::deploy::Digest;
use qalaa_core::i18n::t;
use qalaa_core::store;
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::apps::short;
use super::common::{audit, authorize, internal, not_found, who};
use super::ctx::Ctx;
use super::deploy::{Job, refused, run_job};
use super::html::{esc, form, hidden, redirect, submit, time};
use super::state::AppState;

const TARGETS: i64 = 10;

#[derive(Deserialize)]
pub struct RollbackForm {
    deployment: String,
    key: String,
}

/// The list of earlier successful deployments, with the button for people who may use it.
pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, can_manage: bool) -> String {
    let l = cx.locale;
    let title = esc(&t(l, "rollback.title"));
    let targets = match apps::list_rollback_targets(&st.pool, app.id, TARGETS).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("list rollback targets failed: {e}");
            return format!(
                "<h2>{title}</h2>{}",
                super::html::alert(l, "rollback.error")
            );
        }
    };
    if targets.is_empty() {
        return format!("<h2>{title}</h2><p>{}</p>", esc(&t(l, "rollback.empty")));
    }
    let rows: String = targets
        .iter()
        .map(|d| row(cx, app, d, can_manage))
        .collect();
    format!(
        "<h2>{title}</h2><p>{}</p><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead>\
         <tbody>{rows}</tbody></table>",
        esc(&t(l, "rollback.intro")),
        esc(&t(l, "apps.col.time")),
        esc(&t(l, "apps.col.digest")),
    )
}

fn row(cx: &Ctx, app: &AppRecord, d: &DeploymentRow, can_manage: bool) -> String {
    let l = cx.locale;
    let action = if can_manage {
        // A fresh key per row and page view: a double click replays it, a new view is new.
        let key = new_token().unwrap_or_default();
        form(
            &format!("/apps/{}/rollback", app.id),
            &cx.csrf,
            &format!(
                "{}{}{}",
                hidden("deployment", &d.id.to_string()),
                hidden("key", &key),
                submit(l, "rollback.button")
            ),
        )
    } else {
        String::new()
    };
    format!(
        "<tr><td>{}</td><td class=\"mono\">{}</td><td>{action}</td></tr>",
        time(&d.created_at),
        esc(short(&d.digest)),
    )
}

pub async fn rollback_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<RollbackForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Ok(target) = Uuid::parse_str(f.deployment.trim()) else {
        return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, "rollback.invalid");
    };
    let key = f.key.trim();
    if !(8..=128).contains(&key.len()) {
        return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, "deploy.bad_key");
    }
    if let Some(r) = super::deploy::redirect_managed(&st, cx.locale, id).await {
        return r;
    }
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("get app failed: {e}");
            return internal(cx.locale);
        }
    };
    let server = match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("get server failed: {e}");
            return internal(cx.locale);
        }
    };
    let targets = match apps::list_rollback_targets(&st.pool, id, apps::ROLLBACK_LOOKUP).await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("list rollback targets failed: {e}");
            return internal(cx.locale);
        }
    };
    // The digest comes from the saved row, never from the request.
    let Some(row) = apps::pick_rollback(&targets, target, &app.pinned_digest) else {
        return refused(&cx, StatusCode::CONFLICT, "rollback.invalid");
    };
    let Ok(digest) = Digest::parse(&row.digest) else {
        tracing::error!("saved digest of deployment {target} is not valid");
        return internal(cx.locale);
    };
    match apps::begin_rollback(&st.pool, id, digest.as_str(), key, a.info.user_id, target).await {
        Ok(Begin::Started(dep)) => {
            audit(
                &st,
                who(a),
                actions::ROLLBACK_START,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "deployment": dep, "rollback_of": target, "digest": digest.as_str(),
                }),
            )
            .await;
            let job = Job {
                app,
                server,
                dep,
                digest,
                actor: who(a),
                rollback_of: Some(target),
            };
            tokio::spawn(run_job(st.clone(), job));
            redirect(&format!("/apps/{id}"))
        }
        Ok(Begin::Replay(_)) => redirect(&format!("/apps/{id}")),
        Ok(Begin::KeyReuse) => refused(&cx, StatusCode::CONFLICT, "deploy.key_reuse"),
        Ok(Begin::Busy) => refused(&cx, StatusCode::CONFLICT, "deploy.busy"),
        Err(e) => {
            tracing::error!("begin rollback failed: {e}");
            internal(cx.locale)
        }
    }
}
