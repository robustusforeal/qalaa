//! Small line charts as inline SVG, drawn on the server. No script and no chart library.

use super::html::esc;

const WIDTH: f64 = 120.0;
const HEIGHT: f64 = 28.0;
/// A longer series is thinned to about this many points.
const MAX_POINTS: usize = 90;

/// `values` are drawn left to right against 0..`top` (values outside are clamped).
/// `label` is the text a screen reader gets. Fewer than two points draw a dash.
pub fn sparkline(values: &[f64], top: f64, label: &str) -> String {
    if values.len() < 2 || !top.is_finite() || top <= 0.0 {
        return "-".to_owned();
    }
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
    format!(
        "<svg role=\"img\" aria-label=\"{}\" width=\"{WIDTH}\" height=\"{HEIGHT}\" \
         viewBox=\"0 0 {WIDTH} {HEIGHT}\"><polyline fill=\"none\" stroke=\"currentColor\" \
         stroke-width=\"1.5\" points=\"{}\"/></svg>",
        esc(label),
        points.join(" ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn too_few_points_draw_a_dash() {
        assert_eq!(sparkline(&[], 100.0, "x"), "-");
        assert_eq!(sparkline(&[5.0], 100.0, "x"), "-");
        assert_eq!(sparkline(&[1.0, 2.0], 0.0, "x"), "-");
        assert_eq!(sparkline(&[1.0, 2.0], f64::NAN, "x"), "-");
    }

    #[test]
    fn the_line_runs_from_edge_to_edge_and_is_scaled() {
        let s = sparkline(&[0.0, 100.0], 100.0, "cpu");
        assert!(s.starts_with("<svg role=\"img\" aria-label=\"cpu\""));
        assert!(s.contains("points=\"0.0,27.0 120.0,1.0\""), "{s}");
        assert!(!s.contains("<script"));
    }

    #[test]
    fn out_of_range_and_broken_values_stay_inside_the_box() {
        let s = sparkline(&[-50.0, 500.0, f64::NAN], 100.0, "x");
        assert!(
            s.contains("0.0,27.0") && s.contains("60.0,1.0") && s.contains("120.0,27.0"),
            "{s}"
        );
    }

    #[test]
    fn a_long_series_is_thinned_and_ends_on_the_newest_value() {
        let v: Vec<f64> = (0..1000).map(f64::from).collect();
        let s = sparkline(&v, 1000.0, "x");
        let pts = s
            .split("points=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let n = pts.split(' ').count();
        assert!(n <= MAX_POINTS + 1 && n > 10, "{n}");
        assert!(pts.ends_with("120.0,1.0"), "{pts}");
    }

    #[test]
    fn the_label_is_escaped() {
        let s = sparkline(&[1.0, 2.0], 10.0, "\"><script>alert(1)</script>");
        assert!(!s.contains("<script>") && s.contains("&lt;script&gt;"));
    }
}
