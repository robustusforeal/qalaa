//! Search across the logs of several apps. The panel reads each container's recent lines
//! over SSH (see `qalaa_ssh::SshDocker::container_logs_since`) and matches here, in Rust.
//! The search text never reaches a shell: the remote command holds only numbers and a
//! validated, quoted container name. Every bound lives in this file so the page, the tests
//! and the docs agree: the time window, the lines read per app, the apps searched and the
//! lines returned.

use crate::search::fold;

/// The longest search text, in characters.
pub const MAX_TEXT: usize = 100;
/// Apps searched in one go. More than this and the search says so.
pub const MAX_APPS: usize = 20;
/// Lines read from one container (the newest within the window).
pub const PER_APP_LINES: u32 = 2000;
/// Lines shown, newest first, over all apps.
pub const MAX_RESULTS: usize = 200;
/// A shown line is cut to this many characters.
pub const MAX_LINE: usize = 1000;

/// How far back the search looks. A closed list on purpose: no free-form time text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    Min15,
    Hour1,
    Hour6,
    Hour24,
}

impl Window {
    pub const ALL: [Window; 4] = [Window::Min15, Window::Hour1, Window::Hour6, Window::Hour24];

    pub fn as_str(self) -> &'static str {
        match self {
            Window::Min15 => "15m",
            Window::Hour1 => "1h",
            Window::Hour6 => "6h",
            Window::Hour24 => "24h",
        }
    }

    pub fn parse(raw: Option<&str>) -> Option<Window> {
        let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Some(Window::Hour1);
        };
        Window::ALL.into_iter().find(|w| w.as_str() == s)
    }

    pub fn secs(self) -> u32 {
        match self {
            Window::Min15 => 15 * 60,
            Window::Hour1 => 3600,
            Window::Hour6 => 6 * 3600,
            Window::Hour24 => 24 * 3600,
        }
    }
}

/// Whether older lines of an app were left unread: the byte cap cut them, or the read came
/// back with every line it may hold.
pub fn cut_short(bytes_cut: bool, text: &str) -> bool {
    bytes_cut || text.lines().count() >= PER_APP_LINES as usize
}

/// Drops control characters, trims and cuts to `MAX_TEXT`. `None` when nothing is left.
pub fn normalize_text(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let cut: String = cleaned.trim().chars().take(MAX_TEXT).collect();
    let cut = cut.trim().to_owned();
    (!cut.is_empty()).then_some(cut)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The timestamp Docker put first on the line; lines sort by it.
    pub at: String,
    pub app: String,
    pub line: String,
}

/// The lines of `text` that hold `needle` (case and Arabic marks ignored), as hits of `app`.
pub fn matching(app: &str, text: &str, needle: &str) -> Vec<Hit> {
    let needle = fold(needle);
    text.lines()
        .filter(|l| fold(l).contains(&needle))
        .map(|l| Hit {
            at: l.split(' ').next().unwrap_or("").to_owned(),
            app: app.to_owned(),
            line: l.chars().take(MAX_LINE).collect(),
        })
        .collect()
}

/// Newest first over all apps, at most `MAX_RESULTS`. The flag says lines were left out.
pub fn merge(mut hits: Vec<Hit>) -> (Vec<Hit>, bool) {
    hits.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.app.cmp(&b.app)));
    let more = hits.len() > MAX_RESULTS;
    hits.truncate(MAX_RESULTS);
    (hits, more)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_is_one_of_four_and_defaults_to_an_hour() {
        assert_eq!(Window::parse(None), Some(Window::Hour1));
        assert_eq!(Window::parse(Some(" ")), Some(Window::Hour1));
        assert_eq!(Window::parse(Some("24h")), Some(Window::Hour24));
        for bad in ["25h", "1d", "-1h", "1h; id", "999999999"] {
            assert_eq!(Window::parse(Some(bad)), None, "{bad}");
        }
        assert!(Window::ALL.iter().all(|w| w.secs() <= 24 * 3600));
    }

    #[test]
    fn the_text_is_cleaned_and_bounded() {
        assert_eq!(normalize_text("  ERROR \n"), Some("ERROR".into()));
        assert_eq!(normalize_text("a\u{0}b"), Some("ab".into()));
        assert_eq!(normalize_text("   "), None);
        let long = "x".repeat(500);
        assert_eq!(
            normalize_text(&long).map(|s| s.chars().count()),
            Some(MAX_TEXT)
        );
    }

    #[test]
    fn shell_text_is_only_ever_a_string_to_look_for() {
        let text = "2026-01-01T00:00:01Z ok\n2026-01-01T00:00:02Z ran $(id); rm -rf / 'x'\n";
        let hits = matching("web", text, "$(id); rm -rf / 'x'");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].at, "2026-01-01T00:00:02Z");
    }

    #[test]
    fn matching_ignores_case_and_arabic_marks() {
        let text = "2026-01-01T00:00:01Z Error: boom\n2026-01-01T00:00:02Z خَطَأ في الخادم\n";
        assert_eq!(matching("a", text, "ERROR").len(), 1);
        assert_eq!(matching("a", text, "خطأ").len(), 1);
        assert!(matching("a", text, "missing").is_empty());
    }

    #[test]
    fn merged_results_are_newest_first_and_capped() {
        let mk = |n: usize| Hit {
            at: format!("2026-01-01T00:{:02}:{:02}Z", n / 60, n % 60),
            app: "web".into(),
            line: String::new(),
        };
        let (out, more) = merge((0..MAX_RESULTS + 5).map(mk).collect());
        assert_eq!(out.len(), MAX_RESULTS);
        assert!(more);
        assert!(out.windows(2).all(|w| w[0].at >= w[1].at));
        let (few, more) = merge(vec![mk(1)]);
        assert!(few.len() == 1 && !more);
    }

    #[test]
    fn a_read_that_fills_the_line_cap_counts_as_cut_short() {
        let full = "line\n".repeat(PER_APP_LINES as usize);
        assert!(cut_short(false, &full));
        assert!(!cut_short(false, "line\n"));
        assert!(cut_short(true, ""));
    }

    #[test]
    fn a_long_line_is_cut() {
        let text = format!("2026-01-01T00:00:01Z {}", "y".repeat(MAX_LINE * 2));
        assert_eq!(matching("a", &text, "y")[0].line.chars().count(), MAX_LINE);
    }
}
