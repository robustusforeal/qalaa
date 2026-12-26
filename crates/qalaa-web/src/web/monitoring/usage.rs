//! Resource use per app: CPU and memory charts for a day, a week or a month, and a ranking
//! of the apps on each server. Everyone signed in reads (`ViewMonitoring`). The numbers come
//! from the monitor's own samples (`qalaa_core::monitor::usage`); a stretch nobody sampled
//! is drawn as a gap, never as zero.

use crate::html;
use crate::web::markup::Markup;
use qalaa_core::clock::now_secs;
use std::collections::HashMap;

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::monitor::store as mstore;
use qalaa_core::monitor::usage::{
    APP_CPU, APP_MEM, METRICS, Point, Range, max_gap, segments, summarize,
};
use qalaa_core::store;
use uuid::Uuid;

use crate::web::common::{authorize, internal, nav, not_found};
use crate::web::ctx::Ctx;
use crate::web::html::{esc, page};
use crate::web::state::AppState;

const WIDTH: f64 = 640.0;
const HEIGHT: f64 = 170.0;
const LEFT: f64 = 40.0;
const BOTTOM: f64 = 20.0;
const TOP_PAD: f64 = 6.0;
/// The ranking looks at the last day.
const RANK_SECS: i64 = 86_400;

/// The top of the vertical axis: 100, or higher when a container used more than one core.
fn axis_top(points: &[(i64, f64)]) -> f64 {
    let max = points.iter().map(|p| p.1).fold(0.0_f64, f64::max);
    if max <= 100.0 {
        100.0
    } else {
        (max / 50.0).ceil() * 50.0
    }
}

/// An inline SVG line chart over `[from, to]`. Each run of points is its own line and a lone
/// point is a dot, so a missing stretch stays empty. `label` is what a screen reader gets.
fn chart(points: &[(i64, f64)], range: Range, from: i64, to: i64, label: &str) -> Markup {
    let top = axis_top(points);
    let span = (to - from).max(1) as f64;
    let (w, h) = (WIDTH - LEFT, HEIGHT - BOTTOM - TOP_PAD);
    let xy = |(t, v): (i64, f64)| {
        let x = LEFT + w * ((t - from) as f64 / span).clamp(0.0, 1.0);
        let y = TOP_PAD + h * (1.0 - (v / top).clamp(0.0, 1.0));
        (x, y)
    };
    let mut body = Markup::default();
    for seg in segments(points, max_gap(range)) {
        if let [only] = seg[..] {
            let (x, y) = xy(only);
            body.push(html!(
                "<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"2\" fill=\"currentColor\"/>",
                x = x,
                y = y
            ));
        } else {
            let pts: Vec<String> = seg
                .iter()
                .map(|p| {
                    let (x, y) = xy(*p);
                    format!("{x:.1},{y:.1}")
                })
                .collect();
            body.push(html!(
                "<polyline fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" points=\"{}\"/>",
                esc(&pts.join(" "))
            ));
        }
    }
    let base = TOP_PAD + h;
    html!(
        "<svg role=\"img\" aria-label=\"{label}\" width=\"100%\" viewBox=\"0 0 {WIDTH} {HEIGHT}\" class=\"chart\"><line x1=\"{LEFT}\" y1=\"{base}\" x2=\"{WIDTH}\" y2=\"{base}\" \
         stroke=\"currentColor\" opacity=\".3\"/><line x1=\"{LEFT}\" y1=\"{TOP_PAD}\" x2=\"{WIDTH}\" \
         y2=\"{TOP_PAD}\" stroke=\"currentColor\" opacity=\".15\"/>\
         <text x=\"{tx}\" y=\"{base}\" font-size=\"10\" fill=\"currentColor\" text-anchor=\"end\">0</text>\
         <text x=\"{tx}\" y=\"{ty}\" font-size=\"10\" fill=\"currentColor\" text-anchor=\"end\">{top:.0}%</text>\
         {body}</svg>",
        label = esc(label),
        tx = LEFT - 4.0,
        ty = TOP_PAD + 8.0,
        WIDTH = WIDTH,
        HEIGHT = HEIGHT,
        LEFT = LEFT,
        base = base,
        TOP_PAD = TOP_PAD,
        top = top,
        body = body,
    )
}

fn range_links(l: Locale, base: &str, current: Range) -> Markup {
    let items: Vec<Markup> = Range::ALL
        .into_iter()
        .map(|r| {
            let name = esc(&t(l, &format!("usage.range.{}", r.as_str())));
            if r == current {
                html!("<strong aria-current=\"page\">{name}</strong>", name = name)
            } else {
                html!(
                    "<a href=\"{base}?range={}\">{name}</a>",
                    r.as_str(),
                    base = esc(base),
                    name = name
                )
            }
        })
        .collect();
    html!("<p>{}</p>", Markup::join(&items, " | "))
}

fn one_chart(l: Locale, name_key: &str, series: &[Point], range: Range, now: i64) -> Markup {
    let title = esc(&t(l, name_key));
    let points: Vec<(i64, f64)> = series.iter().map(|p| (p.at, p.avg)).collect();
    let Some((avg, max)) = summarize(series) else {
        return html!(
            "<h2>{title}</h2><p>{}</p>",
            esc(&t(l, "usage.nodata")),
            title = title
        );
    };
    html!(
        "<h2>{title}</h2>{}<p>{}: {avg:.1}% &nbsp; {}: {max:.1}%</p>",
        chart(&points, range, now - range.secs(), now, &t(l, name_key)),
        esc(&t(l, "usage.avg")),
        esc(&t(l, "usage.max")),
        title = title,
        avg = avg,
        max = max,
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
            return internal(l, format_args!("usage: app not read: {e}"));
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
            return internal(l, format_args!("usage: series not read: {e}"));
        }
    };
    let body = html!(
        "<p><a href=\"/apps/{id}\">{}</a> &middot; <a href=\"/monitoring/usage\">{}</a></p>\
         <p>{}</p>{}{}{}",
        esc(&app.name),
        esc(&t(l, "usage.ranking")),
        esc(&t(l, "usage.intro")),
        range_links(l, &format!("/apps/{id}/usage"), range),
        one_chart(l, "usage.cpu", &cpu, range, now),
        one_chart(l, "usage.mem", &mem, range, now),
        id = id,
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

fn pct(v: Option<f64>) -> Markup {
    v.map_or_else(|| html!("-"), |v| html!("{v:.1}%", v = v))
}

fn server_table(l: Locale, name: &str, rows: Vec<Row>) -> Markup {
    let mut out = html!(
        "<section><h2>{}</h2><table><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr>",
        esc(name),
        esc(&t(l, "monitoring.col.name")),
        esc(&t(l, "usage.cpu")),
        esc(&t(l, "usage.mem")),
    );
    for r in rank(rows) {
        out.push(html!(
            "<tr><td><a href=\"/apps/{}/usage\">{}</a></td><td>{}</td><td>{}</td></tr>",
            r.id,
            esc(&r.name),
            pct(r.cpu),
            pct(r.mem),
        ));
    }
    out.push("</table></section>");
    out
}

pub async fn ranking_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewMonitoring, "monitoring").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let (servers, mut all): (_, Vec<AppRecord>) = match tokio::try_join!(
        store::list_server_records(&st.pool),
        apps::list_apps(&st.pool)
    ) {
        Ok(v) => v,
        Err(e) => {
            return internal(l, format_args!("usage ranking failed: {e}"));
        }
    };
    // A limited user ranks only the chosen apps, and sees only the servers they run on.
    let limited = a.info.scope.is_limited();
    all.retain(|app| a.info.scope.allows(app.id));
    let servers: Vec<_> = servers
        .into_iter()
        .filter(|s| !limited || all.iter().any(|app| app.server_id == s.id))
        .collect();
    let targets: Vec<String> = all.iter().map(|a| format!("app:{}", a.id)).collect();
    let avg = match mstore::usage_average(&st.pool, &targets, &METRICS, RANK_SECS).await {
        Ok(m) => m,
        Err(e) => {
            return internal(l, format_args!("usage averages failed: {e}"));
        }
    };
    let get = |a: &AppRecord, metric: &str| {
        avg.get(&(format!("app:{}", a.id), metric.to_owned()))
            .copied()
    };
    let mut body = html!("<p>{}</p>", esc(&t(l, "usage.rank_intro")));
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
        body.push(server_table(l, &s.name, rows));
    }
    if servers.is_empty() {
        body.push(html!("<p>{}</p>", esc(&t(l, "monitoring.no_servers"))));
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
