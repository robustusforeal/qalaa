//! Recovering the apps of a lost server on another one. Owner only, with a recent
//! re-authentication, in three steps: choose the new server and the recovery point, read
//! the plan (which stored backup every database and volume comes back from, and which data
//! will start empty), then confirm by typing the lost server's name. Nothing runs before
//! the last step; the run itself is `recovery_worker`. The panel does not change DNS.

use crate::html;
use crate::web::markup::Markup;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::backup::spec::Kind;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::recovery::store::{self as recovery_store, Recovery, ServerRef, Step};
use qalaa_core::recovery::{self, Data, PlanApp};
use qalaa_core::runtime::Runtime;
use qalaa_core::store::{self, ServerRecord};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::backups::restore::{name_matches, owner_gate};
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Authed;
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{alert, esc, field, form, hidden, page, redirect, submit, time};
use crate::web::monitoring::monitoring_pages::utc_text;
use crate::web::state::AppState;
use qalaa_core::clock::now_secs;

const REACH_TIMEOUT: Duration = Duration::from_secs(10);
const PAST_SHOWN: i64 = 5;

fn path_of(from: Uuid) -> Markup {
    html!("/servers/{from}/recover", from = from)
}

async fn gate<'a>(st: &AppState, cx: &'a Ctx, from: Uuid) -> Result<&'a Authed, Response> {
    owner_gate(st, cx, &format!("server:{from}"), &path_of(from)).await
}

async fn server(st: &AppState, cx: &Ctx, id: Uuid) -> Result<ServerRecord, Response> {
    match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(
            cx.locale,
            format_args!("recovery: server not read: {e}"),
        )),
    }
}

pub(in crate::web) async fn reachable(st: &AppState, rec: &ServerRecord) -> bool {
    matches!(
        tokio::time::timeout(REACH_TIMEOUT, st.docker(rec).engine_version()).await,
        Ok(Ok(_))
    )
}

fn code_text(l: Locale, code: &str) -> String {
    if recovery::CODES.contains(&code) {
        t(l, &format!("recover.code.{code}"))
    } else {
        t(l, &format!("backups.code.{code}"))
    }
}

// ---- step 1: the form ---------------------------------------------------------------

fn past_list(l: Locale, past: &[Recovery]) -> Markup {
    if past.is_empty() {
        return Markup::default();
    }
    let items: Markup = past
        .iter()
        .map(|r| {
            html!(
                "<li><a href=\"/recoveries/{}\">{}</a> ({} {})</li>",
                r.id,
                time(&utc_text(r.created_at)),
                esc(&t(l, "recover.to")),
                esc(&r.to_server_name),
            )
        })
        .collect::<Markup>();
    html!(
        "<h2>{}</h2><ul>{items}</ul>",
        esc(&t(l, "recover.past")),
        items = items
    )
}

fn form_page(
    cx: &Ctx,
    from: &ServerRecord,
    others: &[ServerRecord],
    past: &[Recovery],
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let l = cx.locale;
    let mut body = html!(
        "<p>{}</p><p>{}: <strong class=\"mono\">{}</strong></p>",
        esc(&t(l, "recover.intro")),
        esc(&t(l, "recover.from")),
        esc(&from.name),
    );
    if let Some(k) = error {
        body.push(alert(l, k));
    }
    if others.is_empty() {
        body.push(alert(l, "recover.no_other_servers"));
    } else {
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
            "<p><label>{}<br><select name=\"to\">{options}</select></label></p>{}{}",
            esc(&t(l, "recover.to")),
            field(
                l,
                "recover.point",
                "point",
                "text",
                "",
                "maxlength=\"16\" placeholder=\"2026-12-01 08:30\" dir=\"ltr\" autocomplete=\"off\"",
            ),
            submit(l, "recover.plan_button"),
            options = options,
        );
        body.push(form(
            &format!("{}/plan", path_of(from.id)),
            &cx.csrf,
            &inner,
        ));
    }
    body.push(past_list(l, past));
    body.push("<p><a href=\"/\">&larr;</a></p>");
    page(l, status, "recover.title", &nav(cx), &body)
}

/// Every server but the lost one, and the recoveries from it so far.
async fn form_inputs(
    st: &AppState,
    cx: &Ctx,
    from: &ServerRecord,
) -> Result<(Vec<ServerRecord>, Vec<Recovery>), Response> {
    let servers = store::list_server_records(&st.pool)
        .await
        .map_err(|e| internal(cx.locale, format_args!("recovery: servers not listed: {e}")))?;
    let past = recovery_store::list_for_server(&st.pool, from.id, PAST_SHOWN)
        .await
        .map_err(|e| {
            internal(
                cx.locale,
                format_args!("recovery: past recoveries not listed: {e}"),
            )
        })?;
    Ok((
        servers.into_iter().filter(|s| s.id != from.id).collect(),
        past,
    ))
}

pub async fn form_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = gate(&st, &cx, id).await {
        return r;
    }
    let from = match server(&st, &cx, id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match form_inputs(&st, &cx, &from).await {
        Ok((others, past)) => form_page(&cx, &from, &others, &past, None, StatusCode::OK),
        Err(r) => r,
    }
}

// ---- what the owner chose, checked --------------------------------------------------

/// The new server and the point, validated. The error is a translation key.
async fn chosen(
    st: &AppState,
    from: &ServerRecord,
    to: &str,
    point: i64,
) -> Result<ServerRecord, &'static str> {
    let to_id = Uuid::parse_str(to.trim()).map_err(|_| "recover.invalid.server")?;
    recovery::check_servers(from.id, to_id)?;
    if !(0..=now_secs()).contains(&point) {
        return Err("recover.invalid.point");
    }
    let to = store::get_server(&st.pool, to_id)
        .await
        .map_err(|e| {
            tracing::error!("recovery: server not read: {e}");
            "error.internal"
        })?
        .ok_or("recover.invalid.server")?;
    if !reachable(st, &to).await {
        return Err("recover.invalid.unreachable");
    }
    Ok(to)
}

async fn plan_of(st: &AppState, from: Uuid, point: i64) -> Result<Vec<PlanApp>, &'static str> {
    recovery_store::plan_inputs(&st.pool, from)
        .await
        .map(|apps| recovery::build_plan(apps, point))
        .map_err(|e| {
            tracing::error!("recovery: plan inputs not read: {e}");
            "error.internal"
        })
}

// ---- step 2: the plan ---------------------------------------------------------------

fn what_happens(l: Locale, d: &Data) -> String {
    match d {
        Data::Restore { backup_at, .. } => {
            format!("{} {}", t(l, "recover.data.restore"), utc_text(*backup_at))
        }
        Data::Empty => t(l, "recover.data.empty"),
        Data::Unsupported => t(l, "recover.data.unsupported"),
    }
}

fn kind_text(l: Locale, k: Kind) -> String {
    t(l, &format!("backups.kind.{}", k.as_str()))
}

fn plan_table(l: Locale, plan: &[PlanApp]) -> Markup {
    let mut rows = Markup::default();
    for a in plan {
        let tag = if a.is_database {
            html!(" ({})", esc(&t(l, "recover.plan.database")))
        } else {
            Markup::default()
        };
        if a.data.is_empty() && a.volumes.is_empty() {
            rows.push(html!(
                "<tr><td>{}{}</td><td></td><td>{}</td></tr>",
                esc(&a.name),
                esc(&tag),
                esc(&t(l, "recover.plan.no_data")),
            ));
        }
        for d in &a.data {
            rows.push(html!(
                "<tr><td>{}{}</td><td class=\"mono\">{}: {}</td><td>{}</td></tr>",
                esc(&a.name),
                esc(&tag),
                esc(&kind_text(l, d.kind)),
                esc(&d.label),
                esc(&what_happens(l, &d.data)),
            ));
        }
        for v in &a.volumes {
            rows.push(html!(
                "<tr><td>{}{}</td><td class=\"mono\">{}: {}</td><td>{}</td></tr>",
                esc(&a.name),
                esc(&tag),
                esc(&kind_text(l, Kind::Volume)),
                esc(v),
                esc(&t(l, "recover.data.unsupported")),
            ));
        }
    }
    html!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "recover.col.app")),
        esc(&t(l, "recover.col.data")),
        esc(&t(l, "recover.col.what")),
        rows = rows,
    )
}

/// The box the owner ticks when some data will not be on the new server. Nothing otherwise.
pub(in crate::web) fn ack_box(l: Locale, needed: bool) -> Markup {
    if !needed {
        return Markup::default();
    }
    html!(
        "<p><label><input type=\"checkbox\" name=\"ack\" value=\"1\" required> {}</label></p>",
        esc(&t(l, "recover.ack"))
    )
}

fn plan_page(
    cx: &Ctx,
    from: &ServerRecord,
    to: &ServerRecord,
    point: i64,
    plan: &[PlanApp],
) -> Response {
    let l = cx.locale;
    let mut body = html!(
        "<p>{}: <strong class=\"mono\">{}</strong> &rarr; {}: <strong class=\"mono\">{}</strong></p>\
         <p>{}: <strong>{}</strong></p>",
        esc(&t(l, "recover.from")),
        esc(&from.name),
        esc(&t(l, "recover.to")),
        esc(&to.name),
        esc(&t(l, "recover.point")),
        time(&utc_text(point)),
    );
    if plan.is_empty() {
        body.push(alert(l, "recover.no_apps"));
        body.push(html!("<p><a href=\"{}\">&larr;</a></p>", path_of(from.id)));
        return page(l, StatusCode::OK, "recover.plan.title", &nav(cx), &body);
    }
    body.push(plan_table(l, plan));
    for k in ["recover.warning", "recover.warning_domains"] {
        body.push(html!(
            "<p role=\"alert\" class=\"err\">{}</p>",
            esc(&t(l, k))
        ));
    }
    let inner = html!(
        "{}{}{}{}{}{}",
        hidden("to", &to.id.to_string()),
        hidden("point", &point.to_string()),
        hidden("plan", &recovery::fingerprint(plan)),
        field(
            l,
            "recover.confirm_label",
            "confirm",
            "text",
            "",
            "required maxlength=\"100\" autocomplete=\"off\" dir=\"ltr\"",
        ),
        ack_box(l, plan.iter().any(PlanApp::recovery_leaves_data)),
        submit(l, "recover.submit"),
    );
    body.push(form(&path_of(from.id), &cx.csrf, &inner));
    body.push(html!("<p><a href=\"{}\">&larr;</a></p>", path_of(from.id)));
    page(l, StatusCode::OK, "recover.plan.title", &nav(cx), &body)
}

#[derive(Deserialize)]
pub struct PlanForm {
    #[serde(default)]
    to: String,
    #[serde(default)]
    point: String,
}

pub async fn plan_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<PlanForm>,
) -> Response {
    if let Err(r) = gate(&st, &cx, id).await {
        return r;
    }
    let from = match server(&st, &cx, id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let again = |key: &'static str| async {
        match form_inputs(&st, &cx, &from).await {
            Ok((others, past)) => form_page(
                &cx,
                &from,
                &others,
                &past,
                Some(key),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            Err(r) => r,
        }
    };
    let point = match recovery::parse_point(&f.point, now_secs()) {
        Ok(p) => p,
        Err(k) => return again(k).await,
    };
    let to = match chosen(&st, &from, &f.to, point).await {
        Ok(to) => to,
        Err(k) => return again(k).await,
    };
    match plan_of(&st, from.id, point).await {
        Ok(plan) => plan_page(&cx, &from, &to, point, &plan),
        Err(_) => internal(cx.locale, "recovery plan not built"),
    }
}

// ---- step 3: confirm and start --------------------------------------------------------

#[derive(Deserialize)]
pub struct ConfirmForm {
    #[serde(default)]
    to: String,
    #[serde(default)]
    point: String,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    confirm: String,
    #[serde(default)]
    ack: Option<String>,
}

pub async fn confirm_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<ConfirmForm>,
) -> Response {
    let a = match gate(&st, &cx, id).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let from = match server(&st, &cx, id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let resource = format!("server:{id}");
    let again = |key: &'static str| async {
        match form_inputs(&st, &cx, &from).await {
            Ok((others, past)) => form_page(
                &cx,
                &from,
                &others,
                &past,
                Some(key),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            Err(r) => r,
        }
    };
    if !name_matches(&f.confirm, &from.name) {
        audit(
            &st,
            who(a),
            actions::RECOVERY_START,
            &resource,
            Outcome::Denied,
            serde_json::json!({ "reason": "name_mismatch" }),
        )
        .await;
        return again("recover.invalid.name").await;
    }
    let Ok(point) = f.point.trim().parse::<i64>() else {
        return again("recover.invalid.point").await;
    };
    let to = match chosen(&st, &from, &f.to, point).await {
        Ok(to) => to,
        Err(k) => return again(k).await,
    };
    let plan = match plan_of(&st, from.id, point).await {
        Ok(p) => p,
        Err(_) => return internal(cx.locale, "recovery plan not built"),
    };
    // The list the owner confirmed is the list that runs: if it changed, review it again.
    if plan.is_empty() || recovery::fingerprint(&plan) != f.plan {
        return again("recover.invalid.changed").await;
    }
    if plan.iter().any(PlanApp::recovery_leaves_data) && f.ack.is_none() {
        return again("recover.invalid.ack").await;
    }
    let started = recovery_store::start(
        &st.pool,
        &ServerRef {
            id: from.id,
            name: &from.name,
        },
        &ServerRef {
            id: to.id,
            name: &to.name,
        },
        point,
        a.info.user_id,
        &recovery::seeds(&plan),
    )
    .await;
    match started {
        Ok(Some(run)) => {
            audit(
                &st,
                who(a),
                actions::RECOVERY_START,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "recovery": run, "to": to.id, "point": point, "apps": plan.len(),
                    "backups": recovery::fingerprint(&plan),
                }),
            )
            .await;
            crate::web::servers::recovery_worker::spawn(st.clone(), run);
            redirect(&format!("/recoveries/{run}"))
        }
        Ok(None) => refused(&cx, StatusCode::CONFLICT, "recover.invalid.busy"),
        Err(e) => internal(cx.locale, format_args!("recovery not started: {e}")),
    }
}

// ---- the checklist -------------------------------------------------------------------

fn step_rows(l: Locale, steps: &[Step]) -> Markup {
    let mut out = Markup::default();
    let mut app = None;
    for s in steps {
        if app != Some(s.app_id) {
            if app.is_some() {
                out.push("</tbody></table>");
            }
            app = Some(s.app_id);
            out.push(html!(
                "<h2>{}</h2><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>",
                esc(&s.app_name),
                esc(&t(l, "recover.col.step")),
                esc(&t(l, "apps.col.status")),
                esc(&t(l, "recover.col.code")),
            ));
        }
        let label = if s.label.is_empty() {
            Markup::default()
        } else {
            html!(" <span class=\"mono\">{}</span>", esc(&s.label))
        };
        let code = s
            .error_code
            .as_deref()
            .map_or_else(Markup::default, |c| esc(&code_text(l, c)));
        out.push(html!(
            "<tr><td>{}{label}</td><td>{}</td><td>{code}</td></tr>",
            esc(&t(l, &format!("recover.step.{}", s.kind.as_str()))),
            esc(&t(l, &format!("recover.step_status.{}", s.status))),
            label = label,
            code = code,
        ));
    }
    if app.is_some() {
        out.push("</tbody></table>");
    }
    out
}

pub async fn status_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewBackups, &format!("recovery:{id}")).await {
        return r;
    }
    let l = cx.locale;
    let (rec, steps) = match (
        recovery_store::get(&st.pool, id).await,
        recovery_store::steps(&st.pool, id).await,
    ) {
        (Ok(Some(r)), Ok(s)) => (r, s),
        (Ok(None), _) => return not_found(l),
        (Err(e), _) | (_, Err(e)) => {
            return internal(l, format_args!("recovery status: {e}"));
        }
    };
    let running = rec.status == "running";
    let failed = steps.iter().filter(|s| s.status == "failed").count();
    let mut body = html!(
        "<p>{}: <strong class=\"mono\">{}</strong> &rarr; {}: <strong class=\"mono\">{}</strong></p>\
         <p>{}: {}</p><p>{}: {}</p><p>{}: {}</p><p>{}: <strong>{}</strong></p>",
        esc(&t(l, "recover.from")),
        esc(&rec.from_server_name),
        esc(&t(l, "recover.to")),
        esc(&rec.to_server_name),
        esc(&t(l, "recover.point")),
        time(&utc_text(rec.point)),
        esc(&t(l, "restore.started")),
        time(&utc_text(rec.created_at)),
        esc(&t(l, "restore.finished")),
        time(&rec.finished_at.map_or_else(|| "-".to_owned(), utc_text)),
        esc(&t(l, "restore.status")),
        esc(&t(l, &format!("recover.state.{}", rec.status))),
    );
    if running {
        body.push(html!("<p>{}</p>", esc(&t(l, "recover.running_hint"))));
    } else if failed > 0 {
        body.push(alert(l, "recover.some_failed"));
    }
    body.push(step_rows(l, &steps));
    let held = match recovery_store::held_targets(&st.pool, id).await {
        Ok(h) => h,
        Err(e) => {
            return internal(l, format_args!("recovery status: {e}"));
        }
    };
    if !held.is_empty() {
        let items: Markup = held
            .iter()
            .map(|(app, data)| {
                html!(
                    "<li>{}: <span class=\"mono\">{}</span></li>",
                    esc(app),
                    esc(data)
                )
            })
            .collect::<Markup>();
        body.push(html!(
            "<p role=\"alert\" class=\"err\">{}</p><ul>{items}</ul>",
            esc(&t(l, "recover.backups_off")),
            items = items
        ));
    }
    if !running {
        body.push(html!("<p>{}</p>", esc(&t(l, "recover.dns_note"))));
    }
    body.push(html!(
        "<p><a href=\"/recoveries/{id}\">{}</a> | <a href=\"/\">{}</a></p>",
        esc(&t(l, "restore.refresh")),
        esc(&t(l, "servers.title")),
        id = id,
    ));
    let mut resp = page(
        l,
        StatusCode::OK,
        "recover.checklist.title",
        &nav(&cx),
        &body,
    );
    if running {
        resp.headers_mut().insert(
            header::HeaderName::from_static("refresh"),
            HeaderValue::from_static("3"),
        );
    }
    resp
}
