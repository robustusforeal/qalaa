//! The activity page over the audit log, and its CSV export.

use crate::html;
use crate::web::markup::Markup;
use axum::body::Body;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::stream::{self, Stream, StreamExt};
use qalaa_core::activity::{self, ActivityRow, Filter};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::role::Role;
use serde::Deserialize;
use sqlx::PgPool;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, who};
use crate::web::ctx::Ctx;
use crate::web::html::{empty_state, esc, page, time};
use crate::web::state::AppState;

const PAGE_ROWS: i64 = 200;
/// Rows the export reads at a time. It has no total limit.
const EXPORT_BATCH: i64 = 5000;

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

/// The username or token name, linking to that actor's rows; the raw id when there is none.
fn actor_cell(r: &ActivityRow) -> Markup {
    match &r.actor_name {
        Some(name) => html!(
            "<a href=\"/activity?actor={id}\" title=\"{id}\">{}</a>",
            esc(name),
            id = esc(&r.actor_id),
        ),
        None => esc(&r.actor_id),
    }
}

/// The action, with its `detail` folded under it for those allowed to read it.
fn action_cell(l: Locale, r: &ActivityRow, with_detail: bool) -> Markup {
    if !with_detail || r.detail == "{}" {
        return esc(&r.action);
    }
    html!(
        "{}<details><summary>{}</summary><code dir=\"ltr\">{}</code></details>",
        esc(&r.action),
        esc(&t(l, "activity.detail")),
        esc(&r.detail),
    )
}

/// `with_detail` is for the Owner: the detail can hold addresses of people and clients.
fn render(l: Locale, rows: &[ActivityRow], f: &Filter, with_detail: bool) -> Markup {
    let mut links = html!("<a href=\"/activity\">{}</a>", esc(&t(l, "activity.all")));
    for o in activity::OUTCOMES {
        links.push(html!(
            " <a href=\"/activity?outcome={o}\">{}</a>",
            esc(&t(l, outcome_key(o))),
            o = o
        ));
    }
    let val = |v: &Option<String>| v.as_deref().map(esc).unwrap_or_default();
    let outcome = f
        .outcome
        .map(|o| {
            html!(
                "<input type=\"hidden\" name=\"outcome\" value=\"{o}\">",
                o = o
            )
        })
        .unwrap_or_default();
    let range = html!(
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
        outcome = outcome,
    );
    let head = html!(
        "<p>{links}</p>{range}<p><a href=\"/activity.csv{}\">{}</a></p>",
        // Only letters, digits and `_ . - :` reach the query.
        Markup::trusted(f.query(None)),
        esc(&t(l, "activity.export")),
        links = links,
        range = range
    );
    if rows.is_empty() {
        let none = empty_state(
            l,
            "activity.empty_title",
            "activity.empty",
            "/activity",
            "activity.empty_action",
        );
        return html!("{head}{none}", head = head, none = none);
    }
    let body: Markup = rows
        .iter()
        .map(|r| {
            html!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                time(&r.at),
                actor_cell(r),
                action_cell(l, r, with_detail),
                esc(&r.resource),
                esc(&t(l, outcome_key(&r.outcome))),
            )
        })
        .collect::<Markup>();
    let more = match rows.last() {
        Some(last) if rows.len() as i64 == PAGE_ROWS => html!(
            "<p><a href=\"/activity{}\">{}</a></p>",
            Markup::trusted(f.query(Some(last.id))),
            esc(&t(l, "activity.older"))
        ),
        _ => Markup::default(),
    };
    html!(
        "{head}<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{body}</tbody></table>{more}",
        esc(&t(l, "activity.col.time")),
        esc(&t(l, "activity.col.actor")),
        esc(&t(l, "activity.col.action")),
        esc(&t(l, "activity.col.resource")),
        esc(&t(l, "activity.col.outcome")),
        head = head,
        body = body,
        more = more,
    )
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(p): Query<Params>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ViewLogs, "activity").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let f = filter(&p);
    match activity::list(&st.pool, PAGE_ROWS, &f).await {
        Ok(rows) => page(
            cx.locale,
            StatusCode::OK,
            "activity.title",
            &nav(&cx),
            &render(cx.locale, &rows, &f, a.info.role == Role::Owner),
        ),
        Err(e) => internal(cx.locale, format_args!("activity list failed: {e}")),
    }
}

/// The whole filtered feed as CSV, newest first: `first` and then every older batch.
fn csv_stream(
    pool: PgPool,
    f: Filter,
    first: Vec<ActivityRow>,
    batch: i64,
) -> impl Stream<Item = Result<String, sqlx::Error>> + Send {
    let older_than = move |rows: &[ActivityRow]| {
        rows.last()
            .map(|r| r.id)
            .filter(|_| i64::try_from(rows.len()).is_ok_and(|n| n >= batch))
    };
    let head = activity::to_csv(&first);
    let rest = stream::try_unfold(older_than(&first), move |before| {
        let (pool, f) = (pool.clone(), f.clone());
        async move {
            let Some(before) = before else {
                return Ok(None);
            };
            let f = Filter {
                before: Some(before),
                ..f
            };
            let rows = activity::list(&pool, batch, &f).await?;
            Ok(Some((activity::csv_rows(&rows), older_than(&rows))))
        }
    });
    stream::once(async move { Ok(head) }).chain(rest)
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
    let rows = match activity::list(&st.pool, EXPORT_BATCH, &f).await {
        Ok(r) => r,
        Err(e) => {
            return internal(cx.locale, format_args!("activity export failed: {e}"));
        }
    };
    audit(
        &st,
        who(a),
        actions::ACTIVITY_EXPORT,
        "activity",
        Outcome::Success,
        serde_json::json!({ "filter": f.query(None) }),
    )
    .await;
    let body = Body::from_stream(csv_stream(st.pool.clone(), f, rows, EXPORT_BATCH));
    let mut r = (StatusCode::OK, body).into_response();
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
            actor_name: None,
            detail: "{}".into(),
            action: String::from("deploy"),
            resource: "apps/1".into(),
            outcome: outcome.into(),
        }
    }

    #[test]
    fn values_are_escaped_and_outcomes_translated() {
        let html = render(Locale::En, &[row("denied")], &Filter::default(), false);
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("Denied"));
    }

    #[test]
    fn a_hostile_detail_and_name_are_escaped_and_the_detail_is_the_owners() {
        let r = ActivityRow {
            actor_name: Some("<b>mo".into()),
            detail: "{\"to\": \"<img src=x>\"}".into(),
            ..row("success")
        };
        let owner = render(
            Locale::En,
            std::slice::from_ref(&r),
            &Filter::default(),
            true,
        );
        assert!(owner.contains("&lt;img src=x&gt;") && owner.contains("&lt;b&gt;mo"));
        assert!(!owner.contains("<img") && !owner.contains("<b>mo"));
        let admin = render(Locale::En, &[r], &Filter::default(), false);
        assert!(!admin.contains("img src") && !admin.contains("<details>"));
    }

    #[test]
    fn an_empty_feed_says_so_and_the_export_keeps_the_filter() {
        let html = render(
            Locale::En,
            &[],
            &Filter::parse(Some("failure"), Some("2026-12-01"), None, None, None, None),
            false,
        );
        assert!(html.contains("/activity.csv?outcome=failure&from=2026-12-01"));
        assert!(html.contains("No activity yet."));
    }

    #[test]
    fn every_header_cell_is_a_column_header() {
        let html = render(Locale::En, &[row("success")], &Filter::default(), false);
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
        let html = render(Locale::En, &[], &f, false);
        assert!(html.contains("name=\"action\" value=\"deploy.\""));
        assert!(html.contains("name=\"actor\" value=\"u-1\""));
        assert!(html.contains("/activity.csv?action=deploy.&actor=u-1"));
        // A bad value is ignored like a bad date: the box is empty and the link is plain.
        let bad = Filter::parse(None, None, None, None, Some("x\"><b>"), Some("a b"));
        let html = render(Locale::En, &[], &bad, false);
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
        let html = render(Locale::En, &rows, &f, false);
        assert!(html.contains("/activity?outcome=success&action=deploy.&before=801"));
        assert!(!render(Locale::En, &rows[..3], &f, false).contains("before="));
    }

    #[tokio::test]
    #[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
    async fn the_export_goes_on_past_one_batch() {
        use qalaa_core::audit::{AuditEvent, append};
        let pool = qalaa_core::db::test_pool().await;
        let actor = format!("export-{}", uuid::Uuid::new_v4().simple());
        for _ in 0..5 {
            let event = AuditEvent {
                actor_kind: "system",
                actor_id: actor.clone(),
                actor_role: None,
                action: "test.export".into(),
                resource: "audit_log".into(),
                outcome: Outcome::Success,
                detail: serde_json::json!({}),
            };
            append(&pool, &event).await.unwrap();
        }
        let f = Filter {
            actor: Some(actor.clone()),
            ..Filter::default()
        };
        let first = activity::list(&pool, 2, &f).await.unwrap();
        let chunks: Vec<_> = csv_stream(pool.clone(), f, first, 2).collect().await;
        let csv: String = chunks.into_iter().map(Result::unwrap).collect();
        assert_eq!(csv.lines().count(), 6, "a header and every row");
        assert_eq!(csv.matches(&actor).count(), 5);
    }
}
