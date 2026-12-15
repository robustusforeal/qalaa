//! Resource use per app: CPU and memory charts for a day, a week or a month, and a ranking
//! of the apps on each server. Everyone signed in reads (`ViewMonitoring`). The numbers come
//! from the monitor's own samples (`qalaa_core::monitor::usage`); a stretch nobody sampled
//! is drawn as a gap, never as zero.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::monitor::store as mstore;
use qalaa_core::monitor::usage::{APP_CPU, APP_MEM, METRICS, Range, max_gap, segments};
use qalaa_core::store;
use uuid::Uuid;

use super::common::{authorize, internal, nav, not_found};
use super::ctx::Ctx;
use super::html::{esc, page};
use super::state::AppState;

const WIDTH: f64 = 640.0;
const HEIGHT: f64 = 170.0;
const LEFT: f64 = 40.0;
const BOTTOM: f64 = 20.0;
const TOP_PAD: f64 = 6.0;
/// The ranking looks at the last day.
const RANK_SECS: i64 = 86_400;

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

/// The top of the vertical axis: 100, or higher when a container used more than one core.
fn axis_top(points: &[(i64, f64)]) -> f64 {
    let max = points.iter().map(|p| p.1).fold(0.0_f64, f64::max);
    if max <= 100.0 {
        100.0
    } else {
        (max / 50.0).ceil() * 50.0
    }
}

/// Average and highest value, or `None` without points.
fn summary(points: &[(i64, f64)]) -> Option<(f64, f64)> {
    if points.is_empty() {
        return None;
    }
    let sum: f64 = points.iter().map(|p| p.1).sum();
    let max = points.iter().map(|p| p.1).fold(f64::MIN, f64::max);
    Some((sum / points.len() as f64, max))
}

/// An inline SVG line chart over `[from, to]`. Each run of points is its own line and a lone
/// point is a dot, so a missing stretch stays empty. `label` is what a screen reader gets.
fn chart(points: &[(i64, f64)], range: Range, from: i64, to: i64, label: &str) -> String {
    let top = axis_top(points);
    let span = (to - from).max(1) as f64;
    let (w, h) = (WIDTH - LEFT, HEIGHT - BOTTOM - TOP_PAD);
    let xy = |(t, v): (i64, f64)| {
        let x = LEFT + w * ((t - from) as f64 / span).clamp(0.0, 1.0);
        let y = TOP_PAD + h * (1.0 - (v / top).clamp(0.0, 1.0));
        (x, y)
    };
    let mut body = String::new();
    for seg in segments(points, max_gap(range)) {
        if let [only] = seg[..] {
            let (x, y) = xy(only);
            body.push_str(&format!(
                "<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"2\" fill=\"currentColor\"/>"
            ));
        } else {
            let pts: Vec<String> = seg
                .iter()
                .map(|p| {
                    let (x, y) = xy(*p);
                    format!("{x:.1},{y:.1}")
                })
                .collect();
            body.push_str(&format!(
                "<polyline fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" points=\"{}\"/>",
                pts.join(" ")
            ));
        }
    }
    let base = TOP_PAD + h;
    format!(
        "<svg role=\"img\" aria-label=\"{label}\" width=\"100%\" viewBox=\"0 0 {WIDTH} {HEIGHT}\" \
         style=\"max-width:{WIDTH}px\"><line x1=\"{LEFT}\" y1=\"{base}\" x2=\"{WIDTH}\" y2=\"{base}\" \
         stroke=\"currentColor\" opacity=\".3\"/><line x1=\"{LEFT}\" y1=\"{TOP_PAD}\" x2=\"{WIDTH}\" \
         y2=\"{TOP_PAD}\" stroke=\"currentColor\" opacity=\".15\"/>\
         <text x=\"{tx}\" y=\"{base}\" font-size=\"10\" fill=\"currentColor\" text-anchor=\"end\">0</text>\
         <text x=\"{tx}\" y=\"{ty}\" font-size=\"10\" fill=\"currentColor\" text-anchor=\"end\">{top:.0}%</text>\
         {body}</svg>",
        label = esc(label),
        tx = LEFT - 4.0,
        ty = TOP_PAD + 8.0,
    )
}

fn range_links(l: Locale, base: &str, current: Range) -> String {
    let items: Vec<String> = Range::ALL
        .into_iter()
        .map(|r| {
            let name = esc(&t(l, &format!("usage.range.{}", r.as_str())));
            if r == current {
                format!("<strong aria-current=\"page\">{name}</strong>")
            } else {
                format!("<a href=\"{base}?range={}\">{name}</a>", r.as_str())
            }
        })
        .collect();
    format!("<p>{}</p>", items.join(" | "))
}

fn one_chart(l: Locale, name_key: &str, points: &[(i64, f64)], range: Range, now: i64) -> String {
    let title = esc(&t(l, name_key));
    let Some((avg, max)) = summary(points) else {
        return format!("<h3>{title}</h3><p>{}</p>", esc(&t(l, "usage.nodata")));
    };
    format!(
        "<h3>{title}</h3>{}<p>{}: {avg:.1}% &nbsp; {}: {max:.1}%</p>",
        chart(points, range, now - range.secs(), now, &t(l, name_key)),
        esc(&t(l, "usage.avg")),
        esc(&t(l, "usage.max")),
    )
}

pub async fn app_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewMonitoring, &format!("app:{id}")).await {
        return r;
    }
    let l = cx.locale;
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return not_found(l),
        Err(e) => {
            tracing::error!("usage: app not read: {e}");
            return internal(l);
        }
    };
    let range = Range::parse(q.get("range").map(String::as_str));
    let (target, now) = (format!("app:{id}"), now_secs());
    let (cpu, mem) = match tokio::try_join!(
        mstore::usage_series(&st.pool, &target, APP_CPU, range, now),
        mstore::usage_series(&st.pool, &target, APP_MEM, range, now),
    ) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("usage: series not read: {e}");
            return internal(l);
        }
    };
    let body = format!(
        "<p><a href=\"/apps/{id}\">{}</a> &middot; <a href=\"/monitoring/usage\">{}</a></p>\
         <p>{}</p>{}{}{}",
        esc(&app.name),
        esc(&t(l, "usage.ranking")),
        esc(&t(l, "usage.intro")),
        range_links(l, &format!("/apps/{id}/usage"), range),
        one_chart(l, "usage.cpu", &cpu, range, now),
        one_chart(l, "usage.mem", &mem, range, now),
    );
    page(l, StatusCode::OK, "usage.title", &nav(&cx), &body)
}

/// One app on the ranking page.
#[derive(Debug, Clone, PartialEq)]
struct Row {
    id: Uuid,
    name: String,
    cpu: Option<f64>,
    mem: Option<f64>,
}

/// Most CPU first, then most memory, then name. An app with no numbers goes last.
fn rank(mut rows: Vec<Row>) -> Vec<Row> {
    let key = |v: Option<f64>| v.unwrap_or(f64::NEG_INFINITY);
    rows.sort_by(|a, b| {
        key(b.cpu)
            .total_cmp(&key(a.cpu))
            .then(key(b.mem).total_cmp(&key(a.mem)))
            .then_with(|| a.name.cmp(&b.name))
    });
    rows
}

fn pct(v: Option<f64>) -> String {
    v.map_or_else(|| "-".to_owned(), |v| format!("{v:.1}%"))
}

fn server_table(l: Locale, name: &str, rows: Vec<Row>) -> String {
    let mut out = format!(
        "<section><h3>{}</h3><table><tr><th>{}</th><th>{}</th><th>{}</th></tr>",
        esc(name),
        esc(&t(l, "monitoring.col.name")),
        esc(&t(l, "usage.cpu")),
        esc(&t(l, "usage.mem")),
    );
    for r in rank(rows) {
        out.push_str(&format!(
            "<tr><td><a href=\"/apps/{}/usage\">{}</a></td><td>{}</td><td>{}</td></tr>",
            r.id,
            esc(&r.name),
            pct(r.cpu),
            pct(r.mem),
        ));
    }
    out.push_str("</table></section>");
    out
}

pub async fn ranking_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewMonitoring, "monitoring").await {
        return r;
    }
    let l = cx.locale;
    let (servers, all): (_, Vec<AppRecord>) = match tokio::try_join!(
        store::list_server_records(&st.pool),
        apps::list_apps(&st.pool)
    ) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("usage ranking failed: {e}");
            return internal(l);
        }
    };
    let targets: Vec<String> = all.iter().map(|a| format!("app:{}", a.id)).collect();
    let avg = match mstore::usage_average(&st.pool, &targets, &METRICS, RANK_SECS).await {
        Ok(m) => m,
        Err(e) => {
            tracing::error!("usage averages failed: {e}");
            return internal(l);
        }
    };
    let get = |a: &AppRecord, metric: &str| {
        avg.get(&(format!("app:{}", a.id), metric.to_owned()))
            .copied()
    };
    let mut body = format!("<p>{}</p>", esc(&t(l, "usage.rank_intro")));
    for s in &servers {
        let rows: Vec<Row> = all
            .iter()
            .filter(|a| a.server_id == s.id)
            .map(|a| Row {
                id: a.id,
                name: a.name.clone(),
                cpu: get(a, APP_CPU),
                mem: get(a, APP_MEM),
            })
            .collect();
        body.push_str(&server_table(l, &s.name, rows));
    }
    if servers.is_empty() {
        body.push_str(&format!("<p>{}</p>", esc(&t(l, "monitoring.no_servers"))));
    }
    page(l, StatusCode::OK, "usage.ranking", &nav(&cx), &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: u128, name: &str, cpu: Option<f64>, mem: Option<f64>) -> Row {
        Row {
            id: Uuid::from_u128(n),
            name: name.into(),
            cpu,
            mem,
        }
    }

    #[test]
    fn the_ranking_puts_the_heaviest_first_and_the_unknown_last() {
        let ranked = rank(vec![
            row(1, "idle", None, None),
            row(2, "b-light", Some(5.0), Some(10.0)),
            row(3, "heavy", Some(80.0), Some(1.0)),
            row(4, "a-light", Some(5.0), Some(10.0)),
            row(5, "mem-only", Some(5.0), Some(50.0)),
        ]);
        let names: Vec<&str> = ranked.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["heavy", "mem-only", "a-light", "b-light", "idle"]);
    }

    #[test]
    fn the_axis_grows_only_past_one_core() {
        assert!((axis_top(&[]) - 100.0).abs() < f64::EPSILON);
        assert!((axis_top(&[(0, 99.0), (1, 100.0)]) - 100.0).abs() < f64::EPSILON);
        assert!((axis_top(&[(0, 101.0)]) - 150.0).abs() < f64::EPSILON);
        assert!((axis_top(&[(0, 250.0)]) - 250.0).abs() < f64::EPSILON);
    }

    #[test]
    fn the_summary_is_the_average_and_the_highest_value() {
        assert_eq!(summary(&[]), None);
        assert_eq!(summary(&[(0, 10.0), (1, 30.0)]), Some((20.0, 30.0)));
    }

    #[test]
    fn a_missing_stretch_is_two_lines_not_a_dip_to_zero() {
        let b = Range::Day.bucket_secs();
        let pts = [
            (0, 40.0),
            (b, 50.0),
            (10 * b, 60.0),
            (11 * b, 70.0),
            (30 * b, 5.0),
        ];
        let svg = chart(&pts, Range::Day, 0, 40 * b, "cpu");
        assert_eq!(svg.matches("<polyline").count(), 2, "{svg}");
        assert_eq!(svg.matches("<circle").count(), 1, "the lone point is a dot");
        assert!(svg.starts_with("<svg role=\"img\" aria-label=\"cpu\""));
        assert!(!svg.contains("<script"));
    }

    #[test]
    fn the_label_is_escaped_and_points_outside_the_range_stay_inside_the_box() {
        let svg = chart(
            &[(-100, 500.0), (5, 0.0)],
            Range::Day,
            0,
            100,
            "\"><script>",
        );
        assert!(!svg.contains("<script>") && svg.contains("&lt;script&gt;"));
        assert!(svg.contains("500%"), "the axis grew to fit the point");
    }

    #[test]
    fn range_links_mark_the_current_one_and_link_the_others() {
        let h = range_links(Locale::En, "/apps/x/usage", Range::Week);
        assert!(h.contains("<strong aria-current=\"page\">"));
        assert!(h.contains("href=\"/apps/x/usage?range=day\"") && h.contains("range=month"));
        assert!(!h.contains("range=week"));
    }

    #[test]
    fn every_usage_text_exists_in_both_languages() {
        use qalaa_core::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        let mut keys = vec![
            "usage.title",
            "usage.ranking",
            "usage.intro",
            "usage.rank_intro",
            "usage.cpu",
            "usage.mem",
            "usage.avg",
            "usage.max",
            "usage.nodata",
            "usage.link",
        ];
        let ranges: Vec<String> = Range::ALL
            .iter()
            .map(|r| format!("usage.range.{}", r.as_str()))
            .collect();
        keys.extend(ranges.iter().map(String::as_str));
        for k in keys {
            assert!(ar.contains_key(k) && en.contains_key(k), "{k}");
        }
    }
}
