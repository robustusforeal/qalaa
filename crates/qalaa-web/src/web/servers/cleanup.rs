//! Docker disk cleanup of one server: what is reclaimable, a "Clean now" button, an
//! optional daily or weekly schedule, and the log of past cleanups with the space freed.
//! Looking is read-only. A cleanup removes only what `qalaa_core::cleanup` chose: images no
//! container uses and no app can roll back to, old stopped containers Qalaa did not start,
//! and old build cache. Volumes are listed and never removed. The disk alert is the
//! existing `disk_pct` monitoring rule.

use crate::html;
use crate::web::markup::Markup;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::cleanup::store::{self as cleanup_store, RunRow, Settings};
use qalaa_core::cleanup::{self, Analysis, Every, Inventory};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::monitor::rules::{Obs, Op};
use qalaa_core::monitor::store as mstore;
use qalaa_core::store;
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::backups::backup_pages::human_size;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{
    alert, anchored, empty_section, esc, field, form, form_l, page, redirect, submit, time,
};
use crate::web::monitoring::monitoring_pages::utc_text;
use crate::web::servers::ops_worker::run_cleanup;
use crate::web::state::AppState;
use qalaa_core::clock::now_secs;

const INVENTORY_LIMIT: Duration = Duration::from_secs(45);
const RUNS_SHOWN: i64 = 10;

fn bytes(n: u64) -> String {
    human_size(i64::try_from(n).unwrap_or(i64::MAX))
}

fn df_table(l: Locale, inv: &Inventory) -> Markup {
    let rows: Markup = inv
        .df
        .iter()
        .map(|r| {
            html!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&r.kind),
                r.total,
                r.active,
                esc(&bytes(r.size)),
                esc(&bytes(r.reclaimable)),
            )
        })
        .collect::<Markup>();
    html!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead>\
         <tbody>{rows}</tbody></table>",
        esc(&t(l, "cleanup.col.kind")),
        esc(&t(l, "cleanup.col.total")),
        esc(&t(l, "cleanup.col.active")),
        esc(&t(l, "cleanup.col.size")),
        esc(&t(l, "cleanup.col.reclaimable")),
        rows = rows,
    )
}

fn plan_text(l: Locale, inv: &Inventory, plan: &Analysis) -> Markup {
    let cache = cleanup::df_row(&inv.df, "Build Cache").map_or(0, |r| r.reclaimable);
    let volumes = if inv.volumes.is_empty() {
        esc(&t(l, "cleanup.volumes.none"))
    } else {
        html!(
            "<span class=\"mono\">{}</span>",
            esc(&inv.volumes.join(", "))
        )
    };
    html!(
        "<h2>{}</h2><ul><li>{}: {} ({})</li><li>{}: {}</li><li>{}: {}</li></ul>\
         <p>{}</p><p>{} {volumes}</p>",
        esc(&t(l, "cleanup.plan.title")),
        esc(&t(l, "cleanup.plan.images")),
        plan.images.ids.len(),
        esc(&bytes(plan.images.bytes)),
        esc(&t(l, "cleanup.plan.containers")),
        plan.containers.len(),
        esc(&t(l, "cleanup.plan.cache")),
        esc(&bytes(cache)),
        esc(&t(l, "cleanup.plan.keeps")),
        esc(&t(l, "cleanup.volumes.title")),
        volumes = volumes,
    )
}

/// `can_run` says whether the page has a "Clean now" button the empty state may point at.
fn run_rows(l: Locale, can_run: bool, runs: &[RunRow]) -> Markup {
    if runs.is_empty() {
        return empty_section(
            l,
            can_run,
            "cleanup.runs.empty_title",
            "cleanup.runs.empty",
            "#cleanup-run",
            "cleanup.run",
        );
    }
    let rows: Markup = runs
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
                Some(c) => html!(
                    "{} ({})",
                    esc(&t(l, "jobs.status.failed")),
                    esc(&t(l, &format!("cleanup.code.{c}")))
                ),
                None => esc(&t(l, &format!("jobs.status.{}", r.status))),
            };
            html!(
                "<tr><td>{}</td><td>{}</td><td>{status}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                time(&utc_text(r.started_at)),
                esc(&t(l, &format!("jobs.trigger.{}", r.trigger))),
                esc(&freed),
                esc(&counts), status = status,
            )
        })
        .collect::<Markup>();
    html!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead>\
         <tbody>{rows}</tbody></table>",
        esc(&t(l, "apps.col.time")),
        esc(&t(l, "jobs.col.trigger")),
        esc(&t(l, "apps.col.status")),
        esc(&t(l, "cleanup.col.freed")),
        esc(&t(l, "cleanup.col.removed")),
        rows = rows,
    )
}

fn schedule_form(cx: &Ctx, server: Uuid, s: Option<&Settings>) -> Markup {
    let l = cx.locale;
    let current = s.map_or("off", |s| s.every.as_str());
    let opt = |v: &'static str| {
        html!(
            "<option value=\"{v}\"{}>{}</option>",
            if v == current { " selected" } else { "" },
            esc(&t(l, &format!("cleanup.schedule.{v}"))),
            v = v
        )
    };
    let hour = s.map_or(3, |s| s.at_hour);
    let inner = html!(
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
    let next = s.map_or_else(Markup::default, |s| {
        html!(
            "<p>{}: {}</p>",
            esc(&t(l, "cleanup.schedule.next")),
            time(&utc_text(s.next_run_at))
        )
    });
    html!(
        "<h2>{}</h2><p>{}</p>{next}{}",
        esc(&t(l, "cleanup.schedule.title")),
        esc(&t(l, "cleanup.schedule.intro")),
        form_l(
            l,
            &format!("/servers/{server}/cleanup/schedule"),
            &cx.csrf,
            &inner
        ),
        next = next
    )
}

/// The thresholds of the enabled disk rules that cover this server, the way the monitor
/// applies them (a rule for another server or app does not count).
fn disk_thresholds(rules: &[qalaa_core::monitor::rules::Rule], server: Uuid) -> Vec<f64> {
    let probe = Obs {
        target: format!("server:{server}/disk:/"),
        label: String::new(),
        metric: "disk_pct",
        value: 0.0,
        server_id: server,
        app_id: None,
    };
    let mut v: Vec<f64> = rules
        .iter()
        .filter(|r| r.op == Op::Gt && r.applies(&probe))
        .map(|r| r.threshold)
        .collect();
    v.sort_by(f64::total_cmp);
    v
}

/// The line about disk use and the alert that watches it.
async fn disk_line(st: &AppState, l: Locale, server: Uuid, inv: &Inventory) -> Markup {
    let used = inv.disk_used_pct.map_or_else(
        || esc(&t(l, "cleanup.disk.unknown")),
        |p| html!("{p:.0}%", p = p),
    );
    let alert_text = match mstore::list_rules(&st.pool).await {
        Ok(rules) => {
            let th = disk_thresholds(&rules, server);
            if th.is_empty() {
                esc(&t(l, "cleanup.disk.no_alert"))
            } else {
                let list: Vec<String> = th.iter().map(|x| format!("{x:.0}%")).collect();
                html!(
                    "{} {}",
                    esc(&t(l, "cleanup.disk.alert_at")),
                    esc(&list.join(", "))
                )
            }
        }
        Err(e) => {
            tracing::error!("alert rules not read: {e}");
            esc(&t(l, "cleanup.error.unavailable"))
        }
    };
    html!(
        "<p>{}: <strong>{used}</strong>. {alert_text} <a href=\"/monitoring/rules\">{}</a></p>",
        esc(&t(l, "cleanup.disk.used")),
        esc(&t(l, "cleanup.disk.rules")),
        used = used,
        alert_text = alert_text,
    )
}

#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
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
            return internal(l, format_args!("cleanup server lookup failed: {e}"));
        }
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageServers);
    let docker = st.docker(&server);
    let inv = match tokio::time::timeout(INVENTORY_LIMIT, docker.cleanup_inventory()).await {
        Ok(Ok(out)) => Some(cleanup::parse_inventory(&out)),
        Ok(Err(e)) => {
            tracing::warn!("cleanup inventory of {} failed: {e}", server.name);
            None
        }
        Err(_) => None,
    };
    let mut body = html!(
        "<h2>{}: {}</h2><p>{}</p>",
        esc(&t(l, "cleanup.title")),
        esc(&server.name),
        esc(&t(l, "cleanup.intro"))
    );
    match &inv {
        Some(inv) => {
            body.push(&disk_line(&st, l, id, inv).await);
            body.push(df_table(l, inv));
            // Without the keep set nothing can be said about what would be removed, and
            // an empty one would claim everything is removable.
            match (
                cleanup::consistent(inv),
                cleanup_store::keep_set(&st.pool, id).await,
            ) {
                (true, Ok(keep)) => {
                    let plan = cleanup::analyze(inv, &keep, now_secs());
                    body.push(plan_text(l, inv, &plan));
                }
                (false, _) => body.push(alert(l, "cleanup.error.incomplete")),
                (_, Err(e)) => {
                    tracing::error!("keep set unavailable: {e}");
                    body.push(alert(l, "cleanup.error.unavailable"));
                }
            }
        }
        None => body.push(alert(l, "cleanup.error.inventory")),
    }
    let can_run = can_manage && inv.as_ref().is_some_and(cleanup::consistent);
    if can_run {
        body.push(anchored(
            "cleanup-run",
            &form(
                &format!("/servers/{id}/cleanup/run"),
                &cx.csrf,
                &html!(
                    "<p>{}</p>{}",
                    esc(&t(l, "cleanup.run.confirm")),
                    submit(l, "cleanup.run")
                ),
            ),
        ));
    }
    if can_manage {
        // A failed read must not show "Off": saving that form would delete the schedule.
        match cleanup_store::get_settings(&st.pool, id).await {
            Ok(settings) => body.push(schedule_form(&cx, id, settings.as_ref())),
            Err(e) => {
                tracing::error!("cleanup settings unavailable: {e}");
                body.push(alert(l, "cleanup.error.unavailable"));
            }
        }
    }
    let runs = match cleanup_store::list_runs(&st.pool, id, RUNS_SHOWN).await {
        Ok(runs) => run_rows(l, can_run, &runs),
        Err(e) => {
            tracing::error!("cleanup runs unavailable: {e}");
            alert(l, "cleanup.error.unavailable")
        }
    };
    body.push(html!(
        "<h2>{}</h2>{runs}",
        esc(&t(l, "cleanup.runs.title")),
        runs = runs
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
            return internal(cx.locale, format_args!("cleanup server lookup failed: {e}"));
        }
    };
    let run = match cleanup_store::begin_run(&st.pool, id, "manual", Some(a.info.user_id)).await {
        Ok(Some(run)) => run,
        Ok(None) => return refused(&cx, StatusCode::CONFLICT, "cleanup.error.running"),
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("cleanup of {} not started: {e}", server.name),
            );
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
    st.tasks.clone().job("cleanup", async move {
        run_cleanup(&st, &server, run, by).await
    });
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
            return internal(cx.locale, format_args!("cleanup server lookup failed: {e}"));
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
        Err(e) => internal(
            cx.locale,
            format_args!("saving the cleanup schedule failed: {e}"),
        ),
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
    fn only_the_disk_rules_that_cover_this_server_are_shown() {
        use qalaa_core::monitor::rules::{Rule, Severity};
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let rule = |threshold: f64, server: Option<Uuid>, enabled: bool, metric: &str| Rule {
            id: Uuid::new_v4(),
            metric: metric.into(),
            op: Op::Gt,
            threshold,
            for_secs: 0,
            severity: Severity::Warning,
            cooldown_secs: 0,
            server_id: server,
            app_id: None,
            enabled,
        };
        let rules = [
            rule(85.0, None, false, "disk_pct"),
            rule(70.0, Some(a), true, "disk_pct"),
            rule(90.0, Some(b), true, "disk_pct"),
            rule(95.0, None, true, "mem_pct"),
        ];
        assert_eq!(disk_thresholds(&rules, a), [70.0]);
        assert_eq!(disk_thresholds(&rules, b), [90.0]);
        assert!(disk_thresholds(&rules, Uuid::from_u128(3)).is_empty());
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
        let h = run_rows(Locale::En, false, &runs);
        assert!(h.contains("3 / 1"));
        assert!(h.contains(&*esc(&t(Locale::En, "cleanup.code.ssh_failed"))));
        assert!(
            !h.contains(&format!("{}.code.", "cleanup")),
            "the key must be translated"
        );
        assert!(
            run_rows(Locale::En, false, &[]).contains(&*esc(&t(Locale::En, "cleanup.runs.empty")))
        );
    }
}
