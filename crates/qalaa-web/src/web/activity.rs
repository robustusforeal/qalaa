//! The activity page over the audit log, and its CSV export.

use axum::extract::{Extension, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::activity::{self, ActivityRow};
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
pub struct Filter {
    outcome: Option<String>,
}

fn outcome_key(outcome: &str) -> &'static str {
    match outcome {
        "success" => "activity.outcome.success",
        "denied" => "activity.outcome.denied",
        _ => "activity.outcome.failure",
    }
}

fn render(l: Locale, rows: &[ActivityRow], current: Option<&str>) -> String {
    let mut links = format!("<a href=\"/activity\">{}</a>", esc(&t(l, "activity.all")));
    for o in activity::OUTCOMES {
        links.push_str(&format!(
            " <a href=\"/activity?outcome={o}\">{}</a>",
            esc(&t(l, outcome_key(o)))
        ));
    }
    let export = match current {
        Some(o) => format!("/activity.csv?outcome={o}"),
        None => "/activity.csv".to_owned(),
    };
    let head = format!(
        "<p>{links}</p><p><a href=\"{export}\">{}</a></p>",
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
    format!(
        "{head}<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>{body}</tbody></table>",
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
    Query(f): Query<Filter>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewLogs, "activity").await {
        return r;
    }
    let outcome = activity::parse_outcome(f.outcome.as_deref());
    match activity::list(&st.pool, PAGE_ROWS, outcome).await {
        Ok(rows) => page(
            cx.locale,
            StatusCode::OK,
            "activity.title",
            &nav(&cx),
            &render(cx.locale, &rows, outcome),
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
    Query(f): Query<Filter>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewLogs, "activity").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let outcome = activity::parse_outcome(f.outcome.as_deref());
    let rows = match activity::list(&st.pool, EXPORT_ROWS, outcome).await {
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
        let html = render(Locale::En, &[row("denied")], None);
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("Denied"));
    }

    #[test]
    fn an_empty_feed_says_so_and_the_export_keeps_the_filter() {
        let html = render(Locale::En, &[], Some("failure"));
        assert!(html.contains("outcome=failure"));
        assert!(html.contains("No activity yet."));
    }
}
