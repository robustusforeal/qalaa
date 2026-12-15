//! Docker disk cleanup of one server: what is reclaimable, a "Clean now" button, an
//! optional daily or weekly schedule, and the log of past cleanups with the space freed.
//! Looking is read-only. A cleanup removes only what `qalaa_core::cleanup` chose: images no
//! container uses and no app can roll back to, old stopped containers Qalaa did not start,
//! and old build cache. Volumes are listed and never removed. The disk alert is the
//! existing `disk_pct` monitoring rule.

use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::cleanup::{self, Analysis, Every, Inventory};
use qalaa_core::cleanup_store::{self, RunRow, Settings};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::monitor::rules::Op;
use qalaa_core::monitor::store as mstore;
use qalaa_core::store;
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::backup_worker::now_secs;
use super::backups::human_size;
use super::common::{audit, authorize, internal, nav, not_found, who};
use super::ctx::Ctx;
use super::deploy::refused;
use super::html::{alert, esc, field, form, page, redirect, submit};
use super::monitoring::utc_text;
use super::ops_worker::run_cleanup;
use super::servers::docker_of;
use super::state::AppState;

const INVENTORY_LIMIT: Duration = Duration::from_secs(45);
const RUNS_SHOWN: i64 = 10;

fn bytes(n: u64) -> String {
    human_size(i64::try_from(n).unwrap_or(i64::MAX))
}

fn df_table(l: Locale, inv: &Inventory) -> String {
    let rows: String = inv
        .df
        .iter()
        .map(|r| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&r.kind),
                r.total,
                r.active,
                esc(&bytes(r.size)),
                esc(&bytes(r.reclaimable)),
            )
        })
        .collect();
    format!(
        "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead>\
         <tbody>{rows}</tbody></table>",
        esc(&t(l, "cleanup.col.kind")),
        esc(&t(l, "cleanup.col.total")),
        esc(&t(l, "cleanup.col.active")),
        esc(&t(l, "cleanup.col.size")),
        esc(&t(l, "cleanup.col.reclaimable")),
    )
}

fn plan_text(l: Locale, inv: &Inventory, plan: &Analysis) -> String {
    let cache = cleanup::df_row(&inv.df, "Build Cache").map_or(0, |r| r.reclaimable);
    let volumes = if inv.volumes.is_empty() {
        esc(&t(l, "cleanup.volumes.none"))
    } else {
        format!(
            "<span class=\"mono\">{}</span>",
            esc(&inv.volumes.join(", "))
        )
    };
    format!(
        "<h3>{}</h3><ul><li>{}: {} ({})</li><li>{}: {}</li><li>{}: {}</li></ul>\
         <p>{}</p><p>{} {volumes}</p>",
        esc(&t(l, "cleanup.plan.title")),
        esc(&t(l, "cleanup.plan.images")),
        plan.images.refs.len(),
        esc(&bytes(plan.images.bytes)),
        esc(&t(l, "cleanup.plan.containers")),
        plan.containers.len(),
        esc(&t(l, "cleanup.plan.cache")),
        esc(&bytes(cache)),
        esc(&t(l, "cleanup.plan.keeps")),
        esc(&t(l, "cleanup.volumes.title")),
    )
}

fn run_rows(l: Locale, runs: &[RunRow]) -> String {
    if runs.is_empty() {
        return format!("<p>{}</p>", esc(&t(l, "cleanup.runs.empty")));
    }
    let rows: String = runs
        .iter()
        .map(|r| {
            let freed = r
                .freed_bytes
                .map_or_else(|| "-".to_owned(), human_size);
            let counts = match (r.images_removed, r.containers_removed) {
                (Some(i), Some(c)) => format!("{i} / {c}"),
                _ => "-".to_owned(),
            };
            let status = match &r.error_code {
                Some(c) => format!(
                    "{} ({})",
                    esc(&t(l, "jobs.status.failed")),
                    esc(&t(l, &format!("cleanup.code.{c}")))
                ),
                None => esc(&t(l, &format!("jobs.status.{}", r.status))),
            };
            format!(
                "<tr><td>{}</td><td>{}</td><td>{status}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                esc(&utc_text(r.started_at)),
                esc(&t(l, &format!("jobs.trigger.{}", r.trigger))),
                esc(&freed),
                esc(&counts),
            )
        })
        .collect();
    format!(
        "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead>\
         <tbody>{rows}</tbody></table>",
        esc(&t(l, "apps.col.time")),
        esc(&t(l, "jobs.col.trigger")),
        esc(&t(l, "apps.col.status")),
        esc(&t(l, "cleanup.col.freed")),
        esc(&t(l, "cleanup.col.removed")),
    )
}

fn schedule_form(cx: &Ctx, server: Uuid, s: Option<&Settings>) -> String {
    let l = cx.locale;
    let current = s.map_or("off", |s| s.every.as_str());
    let opt = |v: &str| {
        format!(
            "<option value=\"{v}\"{}>{}</option>",
            if v == current { " selected" } else { "" },
            esc(&t(l, &format!("cleanup.schedule.{v}")))
        )
    };
    let hour = s.map_or(3, |s| s.at_hour);
    let inner = format!(
        "<p><label>{}<br><select name=\"schedule\">{}{}{}</select></label></p>{}{}",
        esc(&t(l, "cleanup.schedule.label")),
        opt("off"),
        opt("daily"),
        opt("weekly"),
        field(
            l,
            "cleanup.schedule.hour",
            "hour",
            "number",
            &hour.to_string(),
            "required min=\"0\" max=\"23\""
        ),
        submit(l, "cleanup.schedule.save"),
    );
    let next = s.map_or_else(String::new, |s| {
        format!(
            "<p>{}: {}</p>",
            esc(&t(l, "cleanup.schedule.next")),
            esc(&utc_text(s.next_run_at))
        )
    });
    format!(
        "<h3>{}</h3><p>{}</p>{next}{}",
        esc(&t(l, "cleanup.schedule.title")),
        esc(&t(l, "cleanup.schedule.intro")),
        form(
            &format!("/servers/{server}/cleanup/schedule"),
            &cx.csrf,
            &inner
        )
    )
}

/// The line about disk use and the alert that watches it.
async fn disk_line(st: &AppState, l: Locale, inv: &Inventory) -> String {
    let used = inv.disk_used_pct.map_or_else(
        || esc(&t(l, "cleanup.disk.unknown")),
        |p| format!("{p:.0}%"),
    );
    let threshold = match mstore::list_rules(&st.pool).await {
        Ok(rules) => rules
            .iter()
            .find(|r| r.enabled && r.metric == "disk_pct" && r.op == Op::Gt)
            .map(|r| r.threshold),
        Err(e) => {
            tracing::error!("alert rules not read: {e}");
            None
        }
    };
    let alert_text = match threshold {
        Some(th) => format!("{} {th:.0}%", esc(&t(l, "cleanup.disk.alert_at"))),
        None => esc(&t(l, "cleanup.disk.no_alert")),
    };
    format!(
        "<p>{}: <strong>{used}</strong>. {alert_text} <a href=\"/monitoring/rules\">{}</a></p>",
        esc(&t(l, "cleanup.disk.used")),
        esc(&t(l, "cleanup.disk.rules")),
    )
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewServers, "cleanup").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let server = match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(l),
        Err(e) => {
            tracing::error!("cleanup server lookup failed: {e}");
            return internal(l);
        }
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageServers);
    let docker = docker_of(&server);
    let inv = match tokio::time::timeout(INVENTORY_LIMIT, docker.cleanup_inventory()).await {
        Ok(Ok(out)) => Some(cleanup::parse_inventory(&out)),
        Ok(Err(e)) => {
            tracing::warn!("cleanup inventory of {} failed: {e}", server.name);
            None
        }
        Err(_) => None,
    };
    let mut body = format!(
        "<h3>{}: {}</h3><p>{}</p>",
        esc(&t(l, "cleanup.title")),
        esc(&server.name),
        esc(&t(l, "cleanup.intro"))
    );
    match &inv {
        Some(inv) => {
            let keep = cleanup_store::keep_set(&st.pool, id)
                .await
                .unwrap_or_else(|e| {
                    tracing::error!("keep set unavailable: {e}");
                    Default::default()
                });
            let plan = cleanup::analyze(inv, &keep, now_secs());
            body.push_str(&disk_line(&st, l, inv).await);
            body.push_str(&df_table(l, inv));
            body.push_str(&plan_text(l, inv, &plan));
        }
        None => body.push_str(&alert(l, "cleanup.error.inventory")),
    }
    if can_manage && inv.is_some() {
        body.push_str(&form(
            &format!("/servers/{id}/cleanup/run"),
            &cx.csrf,
            &format!(
                "<p>{}</p>{}",
                esc(&t(l, "cleanup.run.confirm")),
                submit(l, "cleanup.run")
            ),
        ));
    }
    if can_manage {
        let settings = cleanup_store::get_settings(&st.pool, id)
            .await
            .unwrap_or_else(|e| {
                tracing::error!("cleanup settings unavailable: {e}");
                None
            });
        body.push_str(&schedule_form(&cx, id, settings.as_ref()));
    }
    let runs = cleanup_store::list_runs(&st.pool, id, RUNS_SHOWN)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("cleanup runs unavailable: {e}");
            Vec::new()
        });
    body.push_str(&format!(
        "<h3>{}</h3>{}",
        esc(&t(l, "cleanup.runs.title")),
        run_rows(l, &runs)
    ));
    page(l, StatusCode::OK, "cleanup.title", &nav(&cx), &body)
}

pub async fn run_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("server:{id}");
    let a = match authorize(&st, &cx, Action::ManageServers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let server = match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("cleanup server lookup failed: {e}");
            return internal(cx.locale);
        }
    };
    let run = match cleanup_store::begin_run(&st.pool, id, "manual", Some(a.info.user_id)).await {
        Ok(Some(run)) => run,
        Ok(None) => return refused(&cx, StatusCode::CONFLICT, "cleanup.error.running"),
        Err(e) => {
            tracing::error!("cleanup of {} not started: {e}", server.name);
            return internal(cx.locale);
        }
    };
    audit(
        &st,
        who(a),
        actions::CLEANUP_RUN,
        &resource,
        Outcome::Success,
        serde_json::json!({ "run": run }),
    )
    .await;
    let by = who(a);
    tokio::spawn(async move { run_cleanup(&st, &server, run, by).await });
    redirect(&format!("/servers/{id}/cleanup"))
}

#[derive(Deserialize)]
pub struct ScheduleForm {
    schedule: String,
    hour: String,
}

pub async fn schedule_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<ScheduleForm>,
) -> Response {
    let resource = format!("server:{id}");
    let a = match authorize(&st, &cx, Action::ManageServers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let setting = match f.schedule.as_str() {
        "off" => None,
        other => {
            let hour = f.hour.trim().parse::<u8>().ok().filter(|h| *h <= 23);
            match (Every::parse(other), hour) {
                (Some(e), Some(h)) => Some((e, h)),
                _ => {
                    return refused(
                        &cx,
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "cleanup.invalid.schedule",
                    );
                }
            }
        }
    };
    match store::get_server(&st.pool, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("cleanup server lookup failed: {e}");
            return internal(cx.locale);
        }
    }
    match cleanup_store::set_settings(&st.pool, id, setting, now_secs()).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::CLEANUP_SCHEDULE,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "schedule": setting.map(|(e, _)| e.as_str()).unwrap_or("off"),
                    "hour": setting.map(|(_, h)| h),
                }),
            )
            .await;
            redirect(&format!("/servers/{id}/cleanup"))
        }
        Ok(false) => refused(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "cleanup.invalid.schedule",
        ),
        Err(e) => {
            tracing::error!("saving the cleanup schedule failed: {e}");
            internal(cx.locale)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cx() -> Ctx {
        Ctx {
            locale: Locale::En,
            csrf: "tok".into(),
            ip: String::new(),
            side: Default::default(),
            session: None,
        }
    }

    #[test]
    fn the_schedule_form_marks_the_current_choice_and_carries_the_token() {
        let s = Settings {
            every: Every::Weekly,
            at_hour: 4,
            next_run_at: 1_767_225_600,
        };
        let h = schedule_form(&cx(), Uuid::nil(), Some(&s));
        assert!(h.contains("<option value=\"weekly\" selected>"));
        assert!(!h.contains("<option value=\"daily\" selected>"));
        assert!(h.contains("name=\"csrf\" value=\"tok\"") && h.contains("value=\"4\""));
        let off = schedule_form(&cx(), Uuid::nil(), None);
        assert!(off.contains("<option value=\"off\" selected>"));
    }

    #[test]
    fn a_failed_run_shows_its_reason_and_freed_space_is_readable() {
        let runs = [
            RunRow {
                status: "succeeded".into(),
                trigger: "manual".into(),
                freed_bytes: Some(1_500_000_000),
                images_removed: Some(3),
                containers_removed: Some(1),
                error_code: None,
                started_at: 1_767_225_600,
            },
            RunRow {
                status: "failed".into(),
                trigger: "schedule".into(),
                freed_bytes: None,
                images_removed: None,
                containers_removed: None,
                error_code: Some("ssh_failed".into()),
                started_at: 1_767_225_600,
            },
        ];
        let h = run_rows(Locale::En, &runs);
        assert!(h.contains("3 / 1"));
        assert!(h.contains(&esc(&t(Locale::En, "cleanup.code.ssh_failed"))));
        assert!(
            !h.contains(&format!("{}.code.", "cleanup")),
            "the key must be translated"
        );
        assert!(run_rows(Locale::En, &[]).contains(&esc(&t(Locale::En, "cleanup.runs.empty"))));
    }
}
