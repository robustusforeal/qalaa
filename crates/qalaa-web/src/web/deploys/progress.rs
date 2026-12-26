//! `/apps/{id}/progress`: the latest deploy and build of an app. It refreshes itself with the
//! `Refresh` header while either is unfinished, so the pages with forms never reload.

use crate::html;
use crate::web::markup::Markup;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use qalaa_core::apps::{self, DeployStatus};
use qalaa_core::auth::policy::Action;
use qalaa_core::build::store::{self as builds, BuildStatus};
use qalaa_core::i18n::{Locale, t};
use uuid::Uuid;

use crate::web::common::{authorize, internal, nav, not_found};
use crate::web::ctx::Ctx;
use crate::web::html::{esc, page, time};
use crate::web::state::AppState;

pub fn deploying(s: DeployStatus) -> bool {
    matches!(s, DeployStatus::Pending | DeployStatus::Running)
}

pub fn building(s: BuildStatus) -> bool {
    matches!(s, BuildStatus::Queued | BuildStatus::Running)
}

/// Shown on a page with forms while work is unfinished.
pub fn follow_link(l: Locale, id: Uuid) -> Markup {
    html!(
        "<p><a href=\"/apps/{id}/progress\">{}</a></p>",
        esc(&t(l, "progress.follow")),
        id = id
    )
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewApps, &format!("app:{id}")).await {
        return r;
    }
    let l = cx.locale;
    let read = tokio::try_join!(
        apps::get_app(&st.pool, id),
        apps::list_deployments(&st.pool, id, 1),
        builds::list_builds(&st.pool, id, 1),
    );
    let (app, deploys, latest) = match read {
        Ok((Some(app), deploys, latest)) => (app, deploys, latest),
        Ok((None, ..)) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("progress not read: {e}"));
        }
    };
    let row = |label: &str, state: String, at: &str| {
        html!("<p>{}: {} {}</p>", esc(&t(l, label)), esc(&state), time(at))
    };
    let mut body = html!("<h2>{}</h2>", esc(&app.name));
    let mut busy = false;
    if let Some(d) = deploys.first() {
        busy |= deploying(d.status);
        let state = t(l, &format!("deploy.status.{}", d.status.as_str()));
        body.push(row("progress.deploy", state, &d.created_at));
    }
    if let Some(b) = latest.first() {
        busy |= building(b.status);
        let state = t(l, &format!("builds.status.{}", b.status.as_str()));
        body.push(row("progress.build", state, &b.created_at));
    }
    let note = if busy {
        "progress.running"
    } else {
        "progress.idle"
    };
    body.push(html!(
        "<p role=\"status\">{}</p><p><a href=\"/apps/{id}\">{}</a> | <a href=\"/apps/{id}/builds\">{}</a></p>",
        esc(&t(l, note)),
        esc(&t(l, "progress.back")),
        esc(&t(l, "builds.title")), id = id,
    ));
    let mut resp = page(l, StatusCode::OK, "progress.title", &nav(&cx), &body);
    if busy {
        resp.headers_mut().insert(
            HeaderName::from_static("refresh"),
            HeaderValue::from_static("5"),
        );
    }
    resp
}
