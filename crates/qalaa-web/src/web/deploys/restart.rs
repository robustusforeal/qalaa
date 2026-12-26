//! Restart of an app's running container from the panel. It runs `docker restart` in place,
//! then waits for the same health check a deploy uses. It leases the app in the database for
//! the whole run (`apps::begin_restart`), is refused while a deploy, a rollback or a
//! recovery of the app is running, and every deploy entry point is refused while it runs.

use crate::html;
use crate::web::markup::Markup;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::deploy::HealthTarget;
use qalaa_core::deploy::flow::{self as deploy_flow, Timing};
use qalaa_core::i18n::t;
use qalaa_core::status::health_store;
use qalaa_core::store;
use qalaa_ssh::valid_container;
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::{Authed, Ctx};
use crate::web::deploys::deploy::refused;
use crate::web::html::{alert, esc, form, page, submit};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct RestartForm {
    /// A checkbox: "yes" when ticked, absent otherwise.
    #[serde(default)]
    confirm: String,
}

/// The restart form for the app page, for people who may use it and an app that has a
/// container to restart.
pub fn section(cx: &Ctx, app: &AppRecord, can_manage: bool) -> Markup {
    let l = cx.locale;
    let has_container = app
        .current_container
        .as_deref()
        .is_some_and(valid_container);
    if !can_manage || !has_container {
        return Markup::default();
    }
    let inner = html!(
        "<p><label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required> {}</label></p>{}",
        esc(&t(l, "restart.confirm")),
        submit(l, "restart.button"),
    );
    html!(
        "<h2>{}</h2><p>{}</p>{}",
        esc(&t(l, "restart.title")),
        esc(&t(l, "restart.intro")),
        form(&format!("/apps/{}/restart", app.id), &cx.csrf, &inner),
    )
}

pub async fn restart_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<RestartForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    if f.confirm != "yes" {
        return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, "restart.unconfirmed");
    }
    if !a.info.scope.allows(id) {
        return not_found(l);
    }
    match qalaa_core::database::store::is_database(&st.pool, id).await {
        Ok(false) => {}
        Ok(true) => return crate::web::html::redirect("/databases"),
        Err(e) => {
            return internal(l, format_args!("database check failed: {e}"));
        }
    }
    if let Some(r) = crate::web::apps::stacks::redirect_stack(&st, l, id).await {
        return r;
    }
    let health = match health_store::get(&st.pool, id).await {
        Ok(Some(h)) => h,
        other => {
            return internal(
                l,
                format_args!("health settings of app {id} unreadable: {other:?}"),
            );
        }
    };
    // The lease has to outlast the stop wait, the restart command and the health wait.
    let lease = LEASE_BASE_SECS + health.timeout_secs;
    match apps::begin_restart(&st.pool, id, lease).await {
        Ok(apps::RestartAdmit::Admitted) => {}
        Ok(apps::RestartAdmit::Busy) => {
            return refused(&cx, StatusCode::CONFLICT, "restart.busy");
        }
        Ok(apps::RestartAdmit::NoApp) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("restart admission failed: {e}"));
        }
    }
    let resp = restart_admitted(&st, &cx, a, id, health).await;
    // On failure too. A crash before this line leaves the lease to run out.
    if let Err(e) = apps::end_restart(&st.pool, id).await {
        tracing::error!("restart lease of app {id} not cleared: {e}");
    }
    resp
}

/// Stop wait, restart command and a margin, before the health wait is added.
const LEASE_BASE_SECS: u32 = 150;

/// The restart itself. The app and its server are read only now, after admission, so a
/// deploy that just finished cannot leave this with a removed container.
async fn restart_admitted(
    st: &AppState,
    cx: &Ctx,
    a: &Authed,
    id: Uuid,
    health: health_store::HealthSettings,
) -> Response {
    let l = cx.locale;
    let resource = format!("app:{id}");
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("restart: get app failed: {e}"));
        }
    };
    let Some(container) = app.current_container.clone().filter(|c| valid_container(c)) else {
        return refused(cx, StatusCode::CONFLICT, "restart.no_container");
    };
    let server = match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("restart: server lookup failed: {e}"));
        }
    };
    let timing = Timing {
        health_timeout: Duration::from_secs(health.timeout_secs.into()),
        ..Timing::default()
    };
    let checked = health.enabled;
    let target = HealthTarget {
        port: app.internal_port,
        path: health.path,
        expect: health.expect,
    };
    let docker = st.docker(&server);
    let outcome = deploy_flow::restart(&docker, &container, &target, checked, &timing).await;
    let (status, outcome_kind, code) = match &outcome {
        Ok(()) => (StatusCode::OK, Outcome::Success, None),
        Err(f) => (StatusCode::BAD_GATEWAY, Outcome::Failure, Some(f.code())),
    };
    audit(
        st,
        who(a),
        actions::APP_RESTART,
        &resource,
        outcome_kind,
        serde_json::json!({
            "server": server.name, "container": container, "health_checked": checked, "code": code,
        }),
    )
    .await;
    let back = html!(
        "<p><a href=\"/apps/{id}\">{}</a></p>",
        esc(&t(l, "restart.back")),
        id = id
    );
    let body = match outcome {
        Ok(()) => html!(
            "<p role=\"status\">{}</p>{back}",
            esc(&t(
                l,
                if checked {
                    "restart.done"
                } else {
                    "restart.done_unchecked"
                }
            )),
            back = back
        ),
        Err(f) => {
            tracing::warn!(
                "restart of {container} on {} failed: {}",
                server.name,
                f.code()
            );
            html!(
                "{}<p>{} <span class=\"mono\" dir=\"ltr\">{}</span></p>{back}",
                alert(l, &format!("deploy.code.{}", f.code())),
                esc(&t(l, "restart.reason")),
                esc(&f.detail()),
                back = back,
            )
        }
    };
    page(l, status, "restart.title", &nav(cx), &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use qalaa_core::i18n::Locale;

    fn cx(csrf: &str) -> Ctx {
        Ctx {
            locale: Locale::En,
            csrf: csrf.into(),
            ip: "203.0.113.9".into(),
            side: Default::default(),
            session: None,
        }
    }

    fn app(container: Option<&str>) -> AppRecord {
        AppRecord {
            id: Uuid::nil(),
            name: "web".into(),
            server_id: Uuid::nil(),
            server_name: "s".into(),
            image_repo: "ghcr.io/acme/web".into(),
            pinned_digest: String::new(),
            internal_port: 8080,
            health_path: "/".into(),
            env_enc: Vec::new(),
            current_container: container.map(str::to_owned),
        }
    }

    #[test]
    fn the_form_needs_a_container_and_the_right_to_manage() {
        let c = cx("tok");
        let shown = section(&c, &app(Some("web-1")), true);
        assert!(shown.contains("/apps/00000000-0000-0000-0000-000000000000/restart"));
        assert!(
            shown.contains("name=\"confirm\"") && shown.contains("name=\"csrf\" value=\"tok\"")
        );
        assert!(section(&c, &app(Some("web-1")), false).is_empty());
        assert!(section(&c, &app(None), true).is_empty());
        assert!(section(&c, &app(Some("a; id")), true).is_empty());
    }
}
