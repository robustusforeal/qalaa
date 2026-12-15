//! The activity page over the audit log, and its CSV export.

use axum::extract::{Extension, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::activity::{self, ActivityRow, Filter};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use serde::Deserialize;

use super::actions;
use super::common::{audit, authorize, internal, nav, who};
use super::ctx::Ctx;
use super::html::{esc, page};
use super::state::AppState;

const PAGE_ROWS: i64 = 200;
const EXPORT_ROWS: i64 = 5000;

#[derive(Deserialize)]
pub struct Params {
    outcome: Option<String>,
    from: Option<String>,
    to: Option<String>,
    before: Option<String>,
}

fn filter(p: &Params) -> Filter {
    Filter::parse(
        p.outcome.as_deref(),
        p.from.as_deref(),
        p.to.as_deref(),
        p.before.as_deref(),
    )
}

fn outcome_key(outcome: &str) -> &'static str {
    match outcome {
        "success" => "activity.outcome.success",
        "denied" => "activity.outcome.denied",
        _ => "activity.outcome.failure",
    }
}

fn render(l: Locale, rows: &[ActivityRow], f: &Filter) -> String {
    let mut links = format!("<a href=\"/activity\">{}</a>", esc(&t(l, "activity.all")));
    for o in activity::OUTCOMES {
        links.push_str(&format!(
            " <a href=\"/activity?outcome={o}\">{}</a>",
            esc(&t(l, outcome_key(o)))
        ));
    }
    let val = |v: &Option<String>| v.as_deref().map(esc).unwrap_or_default();
    let outcome = f
        .outcome
        .map(|o| format!("<input type=\"hidden\" name=\"outcome\" value=\"{o}\">"))
        .unwrap_or_default();
    let range = format!(
        "<form method=\"get\" action=\"/activity\">{outcome}<label>{} <input type=\"date\" name=\"from\" value=\"{}\"></label> <label>{} <input type=\"date\" name=\"to\" value=\"{}\"></label> <button type=\"submit\">{}</button></form>",
        esc(&t(l, "activity.from")),
        val(&f.from),
        esc(&t(l, "activity.to")),
        val(&f.to),
        esc(&t(l, "activity.filter")),
    );
    let head = format!(
        "<p>{links}</p>{range}<p><a href=\"/activity.csv{}\">{}</a></p>",
        f.query(None),
        esc(&t(l, "activity.export"))
    );
    if rows.is_empty() {
        return format!("{head}<p>{}</p>", esc(&t(l, "activity.empty")));
    }
    let body: String = rows
        .iter()
        .map(|r| {
            format!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                esc(&r.at),
                esc(&r.actor_id),
                esc(&r.action),
                esc(&r.resource),
                esc(&t(l, outcome_key(&r.outcome))),
            )
        })
        .collect();
    let more = match rows.last() {
        Some(last) if rows.len() as i64 == PAGE_ROWS => format!(
            "<p><a href=\"/activity{}\">{}</a></p>",
            f.query(Some(last.id)),
            esc(&t(l, "activity.older"))
        ),
        _ => String::new(),
    };
    format!(
        "{head}<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>{body}</tbody></table>{more}",
        esc(&t(l, "activity.col.time")),
        esc(&t(l, "activity.col.actor")),
        esc(&t(l, "activity.col.action")),
        esc(&t(l, "activity.col.resource")),
        esc(&t(l, "activity.col.outcome")),
    )
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(p): Query<Params>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewLogs, "activity").await {
        return r;
    }
    let f = filter(&p);
    match activity::list(&st.pool, PAGE_ROWS, &f).await {
        Ok(rows) => page(
            cx.locale,
            StatusCode::OK,
            "activity.title",
            &nav(&cx),
            &render(cx.locale, &rows, &f),
        ),
        Err(e) => {
            tracing::error!("activity list failed: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn csv_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(p): Query<Params>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewLogs, "activity").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let f = Filter {
        before: None,
        ..filter(&p)
    };
    let rows = match activity::list(&st.pool, EXPORT_ROWS, &f).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("activity export failed: {e}");
            return internal(cx.locale);
        }
    };
    audit(
        &st,
        who(a),
        actions::ACTIVITY_EXPORT,
        "activity",
        Outcome::Success,
        serde_json::json!({ "rows": rows.len() }),
    )
    .await;
    let mut r = (StatusCode::OK, activity::to_csv(&rows)).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"qalaa-activity.csv\""),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(outcome: &str) -> ActivityRow {
        ActivityRow {
            id: 1,
            at: "2026-12-13T10:00:00Z".into(),
            actor_kind: "user".into(),
            actor_id: "<script>".into(),
            actor_role: None,
            action: String::from("deploy"),
            resource: "apps/1".into(),
            outcome: outcome.into(),
        }
    }

    #[test]
    fn values_are_escaped_and_outcomes_translated() {
        let html = render(Locale::En, &[row("denied")], &Filter::default());
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("Denied"));
    }

    #[test]
    fn an_empty_feed_says_so_and_the_export_keeps_the_filter() {
        let html = render(
            Locale::En,
            &[],
            &Filter::parse(Some("failure"), Some("2026-12-01"), None, None),
        );
        assert!(html.contains("/activity.csv?outcome=failure&from=2026-12-01"));
        assert!(html.contains("No activity yet."));
    }

    #[test]
    fn a_full_page_links_to_older_rows_keeping_the_filter() {
        let rows: Vec<ActivityRow> = (0..PAGE_ROWS)
            .map(|i| ActivityRow {
                id: 1000 - i,
                ..row("success")
            })
            .collect();
        let f = Filter::parse(Some("success"), None, None, None);
        let html = render(Locale::En, &rows, &f);
        assert!(html.contains("/activity?outcome=success&before=801"));
        assert!(!render(Locale::En, &rows[..3], &f).contains("before="));
    }
}
