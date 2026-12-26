//! Small line charts as inline SVG, drawn on the server. No script and no chart library.

use crate::html;
use crate::web::markup::Markup;
use qalaa_core::i18n::{Locale, t};

use crate::web::html::esc;

const WIDTH: f64 = 120.0;
const HEIGHT: f64 = 28.0;
/// A longer series is thinned to about this many points.
const MAX_POINTS: usize = 90;

/// The sentence a screen reader gets: the name, the newest value and the range, as whole
/// percents. A series that never moved says it was steady.
fn describe(l: Locale, name: &str, values: &[f64], top: f64) -> String {
    let clean = |v: f64| {
        if v.is_finite() {
            v.clamp(0.0, top)
        } else {
            0.0
        }
    };
    let all: Vec<f64> = values.iter().copied().map(clean).collect();
    let last = all.last().copied().unwrap_or(0.0);
    let min = all.iter().copied().fold(f64::INFINITY, f64::min);
    let max = all.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let (last, min, max) = (
        format!("{last:.0}"),
        format!("{min:.0}"),
        format!("{max:.0}"),
    );
    let key = if min == max {
        "spark.flat"
    } else {
        "spark.label"
    };
    t(l, key)
        .replace("{last}", &last)
        .replace("{min}", &min)
        .replace("{max}", &max)
        .replace("{name}", name)
}

/// `values` are drawn left to right against 0..`top` (values outside are clamped).
/// `label` is the metric name; the screen reader text adds the newest value and the range.
/// Fewer than two points draw a dash.
pub fn sparkline(l: Locale, values: &[f64], top: f64, label: &str) -> Markup {
    if values.len() < 2 || !top.is_finite() || top <= 0.0 {
        return html!("-");
    }
    let label = describe(l, label, values, top);
    let step = values.len().div_ceil(MAX_POINTS);
    let mut picked: Vec<f64> = values.iter().copied().step_by(step).collect();
    // Always end on the newest value.
    if let (Some(last), true) = (values.last(), !(values.len() - 1).is_multiple_of(step)) {
        picked.push(*last);
    }
    let n = picked.len();
    let points: Vec<String> = picked
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = WIDTH * i as f64 / (n - 1) as f64;
            let v = if v.is_finite() {
                v.clamp(0.0, top)
            } else {
                0.0
            };
            let y = HEIGHT - 1.0 - (HEIGHT - 2.0) * v / top;
            format!("{x:.1},{y:.1}")
        })
        .collect();
    html!(
        "<svg role=\"img\" aria-label=\"{}\" width=\"{WIDTH}\" height=\"{HEIGHT}\" \
         viewBox=\"0 0 {WIDTH} {HEIGHT}\"><polyline fill=\"none\" stroke=\"currentColor\" \
         stroke-width=\"1.5\" points=\"{}\"/></svg>",
        esc(&label),
        esc(&points.join(" ")),
        WIDTH = WIDTH,
        HEIGHT = HEIGHT
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const EN: Locale = Locale::En;

    #[test]
    fn too_few_points_draw_a_dash() {
        assert_eq!(sparkline(EN, &[], 100.0, "x"), Markup::trusted("-"));
        assert_eq!(sparkline(EN, &[5.0], 100.0, "x"), Markup::trusted("-"));
        assert_eq!(sparkline(EN, &[1.0, 2.0], 0.0, "x"), Markup::trusted("-"));
        assert_eq!(
            sparkline(EN, &[1.0, 2.0], f64::NAN, "x"),
            Markup::trusted("-")
        );
    }

    #[test]
    fn the_line_runs_from_edge_to_edge_and_is_scaled() {
        let s = sparkline(EN, &[0.0, 100.0], 100.0, "cpu");
        assert!(s.starts_with("<svg role=\"img\" aria-label=\"cpu: "));
        assert!(s.contains("points=\"0.0,27.0 120.0,1.0\""), "{s}");
        assert!(!s.contains("<script"));
    }

    #[test]
    fn the_label_has_the_newest_value_and_the_range() {
        let s = sparkline(EN, &[3.4, 41.0, 12.2], 100.0, "CPU");
        assert!(
            s.contains("aria-label=\"CPU: 12 percent now, 3 to 41 over the period\""),
            "{s}"
        );
        let ar = sparkline(Locale::Ar, &[3.4, 41.0, 12.2], 100.0, "CPU");
        assert!(ar.contains("CPU: 12 ") && !ar.contains("{last}") && !ar.contains("{name}"));
    }

    #[test]
    fn a_flat_series_says_it_was_steady() {
        let s = sparkline(EN, &[7.0, 7.2, 6.9], 100.0, "RAM");
        assert!(
            s.contains("aria-label=\"RAM: 7 percent, steady over the period\""),
            "{s}"
        );
        assert!(!s.contains("{min}"));
    }

    #[test]
    fn out_of_range_and_broken_values_stay_inside_the_box() {
        let s = sparkline(EN, &[-50.0, 500.0, f64::NAN], 100.0, "x");
        assert!(
            s.contains("0.0,27.0") && s.contains("60.0,1.0") && s.contains("120.0,27.0"),
            "{s}"
        );
        assert!(s.contains("0 percent now, 0 to 100 over"), "{s}");
    }

    #[test]
    fn a_long_series_is_thinned_and_ends_on_the_newest_value() {
        let v: Vec<f64> = (0..1000).map(f64::from).collect();
        let s = sparkline(EN, &v, 1000.0, "x");
        let Some(pts) = s
            .split("points=\"")
            .nth(1)
            .and_then(|r| r.split('"').next())
        else {
            panic!("no points in {s}");
        };
        let n = pts.split(' ').count();
        assert!(n <= MAX_POINTS + 1 && n > 10, "{n}");
        assert!(pts.ends_with("120.0,1.0"), "{pts}");
    }

    #[test]
    fn the_label_is_escaped() {
        let s = sparkline(EN, &[1.0, 2.0], 10.0, "\"><script>alert(1)</script>");
        assert!(!s.contains("<script>") && s.contains("&lt;script&gt;"));
    }
}
