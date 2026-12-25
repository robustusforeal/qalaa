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
use super::html::{empty_state, esc, page, time};
use super::state::AppState;

const PAGE_ROWS: i64 = 200;
const EXPORT_ROWS: i64 = 5000;

#[derive(Deserialize)]
pub struct Params {
    outcome: Option<String>,
    from: Option<String>,
    to: Option<String>,
    before: Option<String>,
    action: Option<String>,
    actor: Option<String>,
}

fn filter(p: &Params) -> Filter {
    Filter::parse(
        p.outcome.as_deref(),
        p.from.as_deref(),
        p.to.as_deref(),
        p.before.as_deref(),
        p.action.as_deref(),
        p.actor.as_deref(),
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
        "<form method=\"get\" action=\"/activity\">{outcome}<label>{} <input type=\"date\" name=\"from\" value=\"{}\"></label> <label>{} <input type=\"date\" name=\"to\" value=\"{}\"></label> <label>{} <input type=\"text\" name=\"action\" value=\"{}\" maxlength=\"64\" dir=\"ltr\" autocomplete=\"off\"></label> <label>{} <input type=\"text\" name=\"actor\" value=\"{}\" maxlength=\"64\" dir=\"ltr\" autocomplete=\"off\"></label> <button type=\"submit\">{}</button></form>",
        esc(&t(l, "activity.from")),
        val(&f.from),
        esc(&t(l, "activity.to")),
        val(&f.to),
        esc(&t(l, "activity.filter.action")),
        val(&f.action),
        esc(&t(l, "activity.filter.actor")),
        val(&f.actor),
        esc(&t(l, "activity.filter")),
    );
    let head = format!(
        "<p>{links}</p>{range}<p><a href=\"/activity.csv{}\">{}</a></p>",
        f.query(None),
        esc(&t(l, "activity.export"))
    );
    if rows.is_empty() {
        let none = empty_state(
            l,
            "activity.empty_title",
            "activity.empty",
            "/activity",
            "activity.empty_action",
        );
        return format!("{head}{none}");
    }
    let body: String = rows
        .iter()
        .map(|r| {
            format!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                time(&r.at),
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
        "{head}<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{body}</tbody></table>{more}",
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
            &Filter::parse(Some("failure"), Some("2026-12-01"), None, None, None, None),
        );
        assert!(html.contains("/activity.csv?outcome=failure&from=2026-12-01"));
        assert!(html.contains("No activity yet."));
    }

    #[test]
    fn every_header_cell_is_a_column_header() {
        let html = render(Locale::En, &[row("success")], &Filter::default());
        assert_eq!(html.matches("<th ").count(), 5);
        assert_eq!(html.matches("<th scope=\"col\">").count(), 5);
        assert!(!html.contains("<th>"));
    }

    /// Built at run time: a bare lower-case dotted literal in this crate is read as a
    /// locale key by the i18n guard test.
    fn prefix() -> String {
        let mut s = String::from("deploy");
        s.push('.');
        s
    }

    #[test]
    fn the_form_has_action_and_actor_inputs_and_the_export_keeps_both() {
        let p = prefix();
        let f = Filter::parse(None, None, None, None, Some(p.as_str()), Some("u-1"));
        let html = render(Locale::En, &[], &f);
        assert!(html.contains("name=\"action\" value=\"deploy.\""));
        assert!(html.contains("name=\"actor\" value=\"u-1\""));
        assert!(html.contains("/activity.csv?action=deploy.&actor=u-1"));
        // A bad value is ignored like a bad date: the box is empty and the link is plain.
        let bad = Filter::parse(None, None, None, None, Some("x\"><b>"), Some("a b"));
        let html = render(Locale::En, &[], &bad);
        assert!(html.contains("name=\"action\" value=\"\""));
        assert!(html.contains("href=\"/activity.csv\""));
    }

    #[test]
    fn the_csv_filter_is_the_page_filter_without_the_page_cursor() {
        let p = Params {
            outcome: Some("success".into()),
            from: None,
            to: None,
            before: Some("50".into()),
            action: Some(prefix()),
            actor: None,
        };
        let f = Filter {
            before: None,
            ..filter(&p)
        };
        assert_eq!(f.query(None), "?outcome=success&action=deploy.");
    }

    #[test]
    fn a_full_page_links_to_older_rows_keeping_the_filter() {
        let rows: Vec<ActivityRow> = (0..PAGE_ROWS)
            .map(|i| ActivityRow {
                id: 1000 - i,
                ..row("success")
            })
            .collect();
        let p = prefix();
        let f = Filter::parse(Some("success"), None, None, None, Some(p.as_str()), None);
        let html = render(Locale::En, &rows, &f);
        assert!(html.contains("/activity?outcome=success&action=deploy.&before=801"));
        assert!(!render(Locale::En, &rows[..3], &f).contains("before="));
    }
}
