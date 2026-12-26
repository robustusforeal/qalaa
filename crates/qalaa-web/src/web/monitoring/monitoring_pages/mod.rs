//! The monitoring pages: the overview with live values and sparklines, the rules editor
//! and the alert history. Everyone signed in reads; the Owner and Admin change rules.

mod rules;
mod view;

use crate::html;
use crate::web::markup::Markup;
use rules::*;
pub use view::utc_text;
use view::*;

use qalaa_core::clock::now_secs;
use std::collections::HashMap;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::monitor::RULE_METRICS;
use qalaa_core::monitor::mutes::{self, Mute};
use qalaa_core::monitor::rules::{Rule, RuleForm, validate_rule};
use qalaa_core::monitor::store::{self as mstore, Latest};
use qalaa_core::store::{self, ServerRecord};
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::confirm;
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{
    alert, err_attrs, err_msg, esc, form, hidden, latest_note, page, redirect, submit,
    submit_danger, time,
};
use crate::web::monitoring::monitor_worker::{end_alerts, retire_rule};
use crate::web::monitoring::sparkline::sparkline;
use crate::web::state::AppState;

/// Samples older than this are not shown as current.
const FRESH_SECS: f64 = 180.0;
const SPARK_SECS: i64 = 3 * 3600;

type LatestMap = HashMap<(String, String), Latest>;

/// Past this without a finished reading the page warns that the monitor has stopped.
const STALLED_SECS: i64 = 300;

#[derive(serde::Deserialize)]
pub struct MuteForm {
    /// `server:<uuid>` or `app:<uuid>`.
    target: String,
    minutes: i64,
}

pub async fn mute_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<MuteForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let id_after = |prefix| {
        f.target
            .strip_prefix(prefix)
            .and_then(|s| s.parse::<Uuid>().ok())
    };
    let (server, app) = (id_after("server:"), id_after("app:"));
    if (server.is_none() && app.is_none()) || !mutes::MINUTES.contains(&f.minutes) {
        return not_found(cx.locale);
    }
    match mutes::add(&st.pool, server, app, f.minutes).await {
        Ok(Some(id)) => {
            audit(
                &st,
                who(a),
                actions::MONITOR_MUTE,
                &f.target,
                Outcome::Success,
                serde_json::json!({ "mute": id, "minutes": f.minutes }),
            )
            .await;
            redirect("/monitoring")
        }
        Ok(None) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("mute not added: {e}")),
    }
}

pub async fn unmute_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match mutes::remove(&st.pool, id).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::MONITOR_UNMUTE,
                &format!("alert-mute:{id}"),
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/monitoring")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("mute not removed: {e}")),
    }
}

pub async fn overview_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewMonitoring, "monitoring").await {
        return r;
    }
    let l = cx.locale;
    let loaded = tokio::try_join!(
        async { store::list_server_records(&st.pool).await },
        async { apps::list_apps(&st.pool).await },
        async { mstore::latest(&st.pool).await },
        async { mstore::firing_targets(&st.pool).await },
    );
    let (servers, apps, latest, firing) = match loaded {
        Ok(v) => v,
        Err(e) => {
            return internal(l, format_args!("monitoring overview failed: {e}"));
        }
    };
    let targets: Vec<String> = servers.iter().map(|s| format!("server:{}", s.id)).collect();
    let series = mstore::series(&st.pool, &targets, &["cpu_pct", "mem_pct"], SPARK_SECS)
        .await
        .unwrap_or_else(|e| {
            tracing::error!("monitoring series failed: {e}");
            HashMap::new()
        });
    let m: LatestMap = latest
        .into_iter()
        .map(|x| ((x.target.clone(), x.metric.clone()), x))
        .collect();

    let mut body = links(l);
    let now = now_secs();
    if st.monitor_age(now).is_some_and(|age| age > STALLED_SECS) {
        body.push(html!(
            "<p role=\"alert\" class=\"err\">{}</p>",
            esc(&t(l, "monitoring.stalled"))
        ));
    }
    if firing.is_empty() {
        body.push(html!("<p>{}</p>", esc(&t(l, "monitoring.firing.none"))));
    } else {
        body.push(html!(
            "<p role=\"alert\" class=\"err\"><a href=\"/monitoring/history\">{}: {}</a></p>",
            esc(&t(l, "monitoring.firing.some")),
            firing.len()
        ));
    }
    if servers.is_empty() {
        body.push(html!("<p>{}</p>", esc(&t(l, "monitoring.no_servers"))));
    }
    for s in &servers {
        body.push(server_section(l, s, &apps, &m, &series));
    }
    match tokio::try_join!(mutes::list(&st.pool), mutes::in_maintenance(&st.pool)) {
        Ok((list, held)) => body.push(mutes_section(&cx, &list, &held, &servers, &apps)),
        Err(e) => tracing::error!("mutes not read: {e}"),
    }
    page(l, StatusCode::OK, "monitoring.title", &nav(&cx), &body)
}

async fn rules_page(
    st: &AppState,
    cx: &Ctx,
    status: StatusCode,
    can_manage: bool,
    error: Option<&str>,
) -> Response {
    let l = cx.locale;
    let loaded = tokio::try_join!(
        async { mstore::list_rules(&st.pool).await },
        async { store::list_server_records(&st.pool).await },
        async { apps::list_apps(&st.pool).await },
    );
    let (rules, servers, apps) = match loaded {
        Ok(v) => v,
        Err(e) => {
            return internal(l, format_args!("rules page failed: {e}"));
        }
    };
    let mut body = html!(
        "{}<p>{}</p><table>{}",
        links(l),
        esc(&t(l, "monitoring.rules.intro")),
        head(
            l,
            &[
                "monitoring.col.metric",
                "monitoring.col.condition",
                "monitoring.col.for",
                "monitoring.col.severity",
                "monitoring.col.cooldown",
                "monitoring.col.scope",
                "monitoring.col.enabled",
                "monitoring.col.actions",
            ]
        )
    );
    for r in &rules {
        let actions = if can_manage {
            let toggle = form(
                &format!("/monitoring/rules/{}/toggle", r.id),
                &cx.csrf,
                &html!(
                    "{}{}",
                    hidden("on", if r.enabled { "0" } else { "1" }),
                    submit(
                        l,
                        if r.enabled {
                            "monitoring.rule.disable"
                        } else {
                            "monitoring.rule.enable"
                        }
                    )
                ),
            );
            let del = form(
                &format!("/monitoring/rules/{}/delete", r.id),
                &cx.csrf,
                &submit_danger(l, "monitoring.rule.delete"),
            );
            html!("{toggle}{del}", toggle = toggle, del = del)
        } else {
            Markup::default()
        };
        body.push(row(&[
            esc(&t(l, &format!("metric.{}", r.metric))),
            html!(
                "{} {}",
                esc(&t(l, &format!("monitoring.op.{}", r.op.as_str()))),
                r.threshold
            ),
            esc(&minutes_text(r.for_secs)),
            esc(&t(l, &format!("severity.{}", r.severity.as_str()))),
            esc(&minutes_text(r.cooldown_secs)),
            esc(&scope_label(l, r, &servers, &apps)),
            esc(&t(
                l,
                if r.enabled {
                    "monitoring.yes"
                } else {
                    "monitoring.no"
                },
            )),
            actions,
        ]));
    }
    body.push("</table>");
    if can_manage {
        body.push(rule_form_html(cx, &servers, &apps, error));
    }
    page(l, status, "monitoring.rules", &nav(cx), &body)
}

pub async fn rules_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let can = policy::allowed(a.info.role, Action::ManageMonitoring);
    rules_page(&st, &cx, StatusCode::OK, can, None).await
}

pub async fn rules_add_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<RuleForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let rule = match validate_rule(&f) {
        Ok(r) => r,
        Err(e) => {
            return rules_page(
                &st,
                &cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
                Some(e.key()),
            )
            .await;
        }
    };
    match mstore::add_rule(&st.pool, &rule).await {
        Ok(Some(id)) => {
            audit(
                &st,
                who(a),
                actions::MONITOR_RULE_ADD,
                &format!("alert-rule:{id}"),
                Outcome::Success,
                serde_json::json!({
                    "metric": rule.metric,
                    "op": rule.op.as_str(),
                    "threshold": rule.threshold,
                    "for_secs": rule.for_secs,
                    "severity": rule.severity.as_str(),
                    "server": rule.server_id,
                    "app": rule.app_id,
                }),
            )
            .await;
            redirect("/monitoring/rules")
        }
        Ok(None) => {
            rules_page(
                &st,
                &cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
                Some("monitoring.invalid.scope"),
            )
            .await
        }
        Err(e) => internal(cx.locale, format_args!("rule not added: {e}")),
    }
}

#[derive(serde::Deserialize)]
pub struct ToggleForm {
    on: String,
}

pub async fn rule_toggle_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<ToggleForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let on = f.on == "1";
    match mstore::set_rule_enabled(&st.pool, id, on).await {
        Ok(true) => {
            if !on {
                end_alerts(&st, |rule, _, _| {
                    (rule == id).then_some("the rule was switched off")
                })
                .await;
                if let Err(e) = mstore::forget_breaches(&st.pool, id).await {
                    tracing::error!("breaches of a switched off rule not cleared: {e}");
                }
            }
            audit(
                &st,
                who(a),
                actions::MONITOR_RULE_TOGGLE,
                &format!("alert-rule:{id}"),
                Outcome::Success,
                serde_json::json!({ "enabled": on }),
            )
            .await;
            redirect("/monitoring/rules")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("rule not toggled: {e}")),
    }
}

pub async fn rule_delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let rules = match mstore::list_rules(&st.pool).await {
        Ok(v) => v,
        Err(e) => {
            return internal(cx.locale, format_args!("alert rules not read: {e}"));
        }
    };
    let Some(rule) = rules.into_iter().find(|r| r.id == id) else {
        return refused(&cx, StatusCode::NOT_FOUND, "error.not_found");
    };
    let name = format!(
        "{} {} {}",
        t(cx.locale, &format!("metric.{}", rule.metric)),
        t(cx.locale, &format!("monitoring.op.{}", rule.op.as_str())),
        rule.threshold
    );
    if let Some(r) = confirm::ask(
        &cx,
        "monitoring.rule.delete",
        &name,
        "confirm.rule",
        "/monitoring/rules",
        &[],
    ) {
        return r;
    }
    // Its alerts end only if it is deleted: one without the other loses or invents a notice.
    let mut ending = match retire_rule(&st, id).await {
        Ok(e) => e,
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("monitoring: alerts of the rule not ended: {e}"),
            );
        }
    };
    match mstore::delete_rule(&mut *ending.tx, id).await {
        Ok(true) => {
            if let Err(e) = ending.commit(&st).await {
                return internal(cx.locale, format_args!("delete rule not committed: {e}"));
            }
            audit(
                &st,
                who(a),
                actions::MONITOR_RULE_DELETE,
                &format!("alert-rule:{id}"),
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/monitoring/rules")
        }
        Ok(false) => refused(&cx, StatusCode::NOT_FOUND, "error.not_found"),
        Err(e) => internal(cx.locale, format_args!("rule not deleted: {e}")),
    }
}

// ---- history ---------------------------------------------------------------

const HISTORY_ROWS: i64 = 200;

pub async fn history_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewMonitoring, "monitoring").await {
        return r;
    }
    let l = cx.locale;
    let rows = match mstore::list_history(&st.pool, HISTORY_ROWS).await {
        Ok(r) => r,
        Err(e) => {
            return internal(l, format_args!("history failed: {e}"));
        }
    };
    let mut body = html!(
        "{}<table>{}",
        links(l),
        head(
            l,
            &[
                "monitoring.col.time",
                "monitoring.col.event",
                "monitoring.col.metric",
                "monitoring.col.target",
                "monitoring.col.value",
                "monitoring.col.severity",
                "monitoring.col.delivery",
            ]
        )
    );
    if rows.is_empty() {
        body = html!(
            "{}<p>{}</p>",
            links(l),
            esc(&t(l, "monitoring.history.empty"))
        );
    } else {
        for r in &rows {
            let event = if r.event == "firing" {
                "monitoring.event.firing"
            } else {
                "monitoring.event.resolved"
            };
            body.push(row(&[
                time(&utc_text(r.at)),
                esc(&t(l, event)),
                esc(&t(l, &format!("metric.{}", r.metric))),
                html!("<code>{}</code>", esc(&r.label)),
                r.value.map_or_else(
                    || html!("-"),
                    |v| html!("{v:.1} / {:.1}", r.threshold, v = v),
                ),
                esc(&t(l, &format!("severity.{}", r.severity))),
                esc(&delivery_text(l, &r.delivery)),
            ]));
        }
        body.push("</table>");
        body.push(latest_note(l, rows.len(), HISTORY_ROWS));
    }
    page(l, StatusCode::OK, "monitoring.history", &nav(&cx), &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_formatted_from_unix_seconds() {
        assert_eq!(utc_text(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc_text(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(utc_text(1_796_825_040), "2026-12-09 14:04 UTC");
        assert_eq!(utc_text(-1), "1969-12-31 23:59 UTC");
    }

    #[test]
    fn a_stale_sample_is_not_shown_as_current() {
        let fresh = Latest {
            target: "t".into(),
            metric: "m".into(),
            value: 41.6,
            age_secs: 30.0,
        };
        let stale = Latest {
            age_secs: 900.0,
            ..fresh.clone()
        };
        assert_eq!(pct(Some(&fresh)), Markup::trusted("42%"));
        assert_eq!(pct(Some(&stale)), Markup::trusted("-"));
        assert_eq!(pct(None), Markup::trusted("-"));
        assert_eq!(num(Some(&fresh), 1), Markup::trusted("41.6"));
    }

    #[test]
    fn select_marks_the_choice_and_escapes_everything() {
        let s = select(
            "a\"b",
            &[("x".into(), "<X>".into()), ("y".into(), "Y".into())],
            "y",
        );
        assert!(s.contains("name=\"a&quot;b\""));
        assert!(s.contains("&lt;X&gt;") && s.contains("value=\"y\" selected"));
    }

    #[test]
    fn a_rule_error_marks_only_its_own_control() {
        let sel = select("op", &[("gt".into(), "a".into())], "gt");
        let hit = labelled_err(
            Locale::En,
            "monitoring.form.op",
            "op",
            &sel,
            "monitoring.invalid.op",
            Some("monitoring.invalid.op"),
        );
        assert!(
            hit.contains("<select name=\"op\" aria-invalid=\"true\" aria-describedby=\"op-err\">")
        );
        assert!(hit.contains("<span id=\"op-err\""));
        let miss = labelled_err(
            Locale::En,
            "monitoring.form.op",
            "op",
            &sel,
            "monitoring.invalid.op",
            Some("monitoring.invalid.scope"),
        );
        assert_eq!(miss, labelled(Locale::En, "monitoring.form.op", &sel));
    }

    #[test]
    fn names_are_listed_once_in_order() {
        let mk = |tg: &str, m: &str| {
            (
                (tg.to_owned(), m.to_owned()),
                Latest {
                    target: tg.into(),
                    metric: m.into(),
                    value: 1.0,
                    age_secs: 1.0,
                },
            )
        };
        let m: LatestMap = [
            mk("c:1/b", "x"),
            mk("c:1/b", "y"),
            mk("c:1/a", "x"),
            mk("other", "x"),
        ]
        .into();
        assert_eq!(names_after(&m, "c:1/"), ["a", "b"]);
    }

    #[test]
    fn a_container_missing_from_the_newest_round_is_not_listed() {
        let mk = |tg: &str, m: &str, age: f64| {
            (
                (tg.to_owned(), m.to_owned()),
                Latest {
                    target: tg.into(),
                    metric: m.into(),
                    value: 1.0,
                    age_secs: age,
                },
            )
        };
        // Two removed containers last seen 60 s ago, one new one seen now.
        let m: LatestMap = [
            mk("container:1/old-a", "container_running", 60.0),
            mk("container:1/old-b", "container_running", 60.0),
            mk("container:1/new", "container_running", 2.0),
            mk("container:1/new", "container_cpu_pct", 2.0),
            mk("container:2/other", "container_running", 40.0),
        ]
        .into();
        assert_eq!(names_in_latest_round(&m, "container:1/"), ["new"]);
        assert_eq!(names_in_latest_round(&m, "container:2/"), ["other"]);
        assert!(names_in_latest_round(&m, "container:3/").is_empty());
    }

    #[test]
    fn delivery_results_are_words_and_unknown_ones_stay() {
        assert_eq!(
            delivery_text(Locale::En, "email:ok webhook:failed"),
            "Email: sent, Webhook: failed"
        );
        assert_eq!(delivery_text(Locale::En, "sms:ok odd"), "sms:ok, odd");
        assert_eq!(delivery_text(Locale::En, ""), "-");
    }
}
