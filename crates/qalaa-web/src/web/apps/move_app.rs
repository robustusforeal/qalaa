//! Moving one app to another server. Owner only, with a recent re-authentication, like a
//! restore. It is a recovery of one app from a server that is still alive, so it runs on the
//! recovery checklist (`recovery_worker`): a fresh backup of its data, a held deploy on the new
//! server, the restore, a health check, then the record and the routes switch and the old copy
//! is stopped. A failure before the switch leaves the app running on the old server. The panel
//! does not change DNS.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::database::store as database_store;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::recovery::store::{self as recovery_store, ServerRef};
use qalaa_core::recovery::{self, Data, PlanApp};
use qalaa_core::role::Role;
use qalaa_core::store::{self, ServerRecord};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::backups::restore::{name_matches, owner_gate};
use crate::web::common::{audit, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{alert, esc, field, form, page, redirect, submit};
use crate::web::servers::recovery::{ack_box, reachable};
use crate::web::state::AppState;
use qalaa_core::clock::now_secs;

fn path_of(app: Uuid) -> Markup {
    html!("/apps/{app}/move", app = app)
}

/// The "Move to server" link on the app page, for the owner.
pub(in crate::web) fn link(l: Locale, app: Uuid, role: Role) -> Markup {
    if policy::allowed(role, Action::RestoreBackups) {
        html!(
            " | <a href=\"{}\">{}</a>",
            path_of(app),
            esc(&t(l, "move.link"))
        )
    } else {
        Markup::default()
    }
}

/// What the move does with each data target, one line each.
fn data_lines(l: Locale, plan: &PlanApp) -> Markup {
    if plan.data.is_empty() && plan.volumes.is_empty() {
        return html!("<p>{}</p>", esc(&t(l, "move.no_data")));
    }
    let items: Markup = plan
        .data
        .iter()
        .map(|d| {
            let what = match d.data {
                Data::Unsupported => t(l, "move.data.not_copied"),
                Data::Restore { .. } | Data::Empty => t(l, "move.data.copied"),
            };
            html!(
                "<li><span class=\"mono\">{}</span>: {}</li>",
                esc(&d.label),
                esc(&what)
            )
        })
        .chain(plan.volumes.iter().map(|v| {
            html!(
                "<li><span class=\"mono\">{}</span>: {}</li>",
                esc(v),
                esc(&t(l, "move.data.volume_not_copied"))
            )
        }))
        .collect::<Markup>();
    html!("<ul>{items}</ul>", items = items)
}

fn form_page(
    cx: &Ctx,
    app: &AppRecord,
    others: &[ServerRecord],
    plan: &PlanApp,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let l = cx.locale;
    let mut body = html!(
        "<p>{}</p><p>{}: <strong class=\"mono\">{}</strong> ({})</p>",
        esc(&t(l, "move.intro")),
        esc(&t(l, "move.app")),
        esc(&app.name),
        esc(&app.server_name),
    );
    if let Some(k) = error {
        body.push(alert(l, k));
    }
    if others.is_empty() {
        body.push(alert(l, "recover.no_other_servers"));
        return page(l, status, "move.title", &nav(cx), &body);
    }
    body.push(html!(
        "<h2>{}</h2>{}",
        esc(&t(l, "move.data")),
        data_lines(l, plan)
    ));
    for k in ["move.estimate", "move.warning", "move.warning_domains"] {
        body.push(html!(
            "<p role=\"alert\" class=\"err\">{}</p>",
            esc(&t(l, k))
        ));
    }
    let options: Markup = others
        .iter()
        .map(|s| {
            html!(
                "<option value=\"{}\">{}</option>",
                s.id,
                esc(&format!("{} ({})", s.name, s.host))
            )
        })
        .collect::<Markup>();
    let inner = html!(
        "<p><label>{}<br><select name=\"to\">{options}</select></label></p>{}{}{}",
        esc(&t(l, "recover.to")),
        field(
            l,
            "move.confirm_label",
            "confirm",
            "text",
            "",
            "required maxlength=\"100\" autocomplete=\"off\" dir=\"ltr\"",
        ),
        ack_box(l, plan.move_leaves_data()),
        submit(l, "move.submit"),
        options = options,
    );
    body.push(form(&path_of(app.id), &cx.csrf, &inner));
    body.push(html!("<p><a href=\"/apps/{}\">&larr;</a></p>", app.id));
    page(l, status, "move.title", &nav(cx), &body)
}

/// The app, the other servers and what the move does with its data.
async fn inputs(
    st: &AppState,
    cx: &Ctx,
    id: Uuid,
) -> Result<(AppRecord, Vec<ServerRecord>, PlanApp), Response> {
    let l = cx.locale;
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return Err(not_found(l)),
        Err(e) => {
            return Err(internal(l, format_args!("move: app not read: {e}")));
        }
    };
    match database_store::is_database(&st.pool, id).await {
        Ok(false) => {}
        Ok(true) => {
            return Err(refused(cx, StatusCode::CONFLICT, "move.invalid.database"));
        }
        Err(e) => {
            return Err(internal(
                l,
                format_args!("move: database check failed: {e}"),
            ));
        }
    }
    if let Some(r) = crate::web::apps::stacks::redirect_stack(st, l, id).await {
        return Err(r);
    }
    let servers = store::list_server_records(&st.pool)
        .await
        .map_err(|e| internal(l, format_args!("move: servers not listed: {e}")))?;
    let inputs = recovery_store::plan_inputs(&st.pool, app.server_id)
        .await
        .map_err(|e| internal(l, format_args!("move: plan inputs not read: {e}")))?;
    let mine: Vec<_> = inputs.into_iter().filter(|a| a.app == id).collect();
    let Some(plan) = recovery::build_plan(mine, now_secs()).into_iter().next() else {
        return Err(not_found(l));
    };
    let others = servers
        .into_iter()
        .filter(|s| s.id != app.server_id)
        .collect();
    Ok((app, others, plan))
}

pub async fn form_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = owner_gate(&st, &cx, &format!("app:{id}"), &path_of(id)).await {
        return r;
    }
    match inputs(&st, &cx, id).await {
        Ok((app, others, plan)) => form_page(&cx, &app, &others, &plan, None, StatusCode::OK),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct MoveForm {
    #[serde(default)]
    to: String,
    #[serde(default)]
    confirm: String,
    #[serde(default)]
    ack: Option<String>,
}

pub async fn move_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<MoveForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match owner_gate(&st, &cx, &resource, &path_of(id)).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (app, others, plan) = match inputs(&st, &cx, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let again = |key: &str| {
        form_page(
            &cx,
            &app,
            &others,
            &plan,
            Some(key),
            StatusCode::UNPROCESSABLE_ENTITY,
        )
    };
    if !name_matches(&f.confirm, &app.name) {
        audit(
            &st,
            who(a),
            actions::APP_MOVE_START,
            &resource,
            Outcome::Denied,
            serde_json::json!({ "reason": "name_mismatch" }),
        )
        .await;
        return again("move.invalid.name");
    }
    if plan.move_leaves_data() && f.ack.is_none() {
        return again("recover.invalid.ack");
    }
    let Some(to) = Uuid::parse_str(f.to.trim())
        .ok()
        .and_then(|u| others.iter().find(|s| s.id == u))
    else {
        return again("recover.invalid.server");
    };
    if let Err(k) = recovery::check_servers(app.server_id, to.id) {
        return again(k);
    }
    if !reachable(&st, to).await {
        return again("recover.invalid.unreachable");
    }
    let from = ServerRef {
        id: app.server_id,
        name: &app.server_name,
    };
    let started = recovery_store::start_kind(
        &st.pool,
        &from,
        &ServerRef {
            id: to.id,
            name: &to.name,
        },
        now_secs(),
        a.info.user_id,
        &recovery::move_seeds(&plan),
        "move",
    )
    .await;
    match started {
        Ok(Some(run)) => {
            audit(
                &st,
                who(a),
                actions::APP_MOVE_START,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "move": run, "from": app.server_id, "to": to.id, "app": app.name,
                }),
            )
            .await;
            crate::web::servers::recovery_worker::spawn(st.clone(), run);
            redirect(&format!("/recoveries/{run}"))
        }
        Ok(None) => refused(&cx, StatusCode::CONFLICT, "recover.invalid.busy"),
        Err(e) => internal(cx.locale, format_args!("move not started: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_owner_sees_the_link() {
        let id = Uuid::nil();
        assert!(link(Locale::En, id, Role::Owner).contains("/move"));
        assert!(link(Locale::En, id, Role::Admin).is_empty());
        assert!(link(Locale::En, id, Role::Viewer).is_empty());
    }
}
