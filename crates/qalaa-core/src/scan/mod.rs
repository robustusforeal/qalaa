//! Vulnerability scan of an image before it is deployed. This file is the pure part: the
//! rule of one app, the reading of what the scanner printed, and the decision. The scanner
//! itself runs on the app's server through the runtime (`Runtime::scan`), so the image never
//! leaves that server. Errors are i18n keys.
//!
//! The scanner prints one finding per line, five fields separated by a tab:
//! `id`, `severity`, `package`, `installed version`, `fixed version` (the last may be empty).
//! Anything else on a line is ignored, and a line that does not start with a plausible id is
//! skipped, so a banner or a log line from the scanner can never become a finding.

#[cfg(feature = "db")]
pub mod store;

use serde::{Deserialize, Serialize};

/// Every i18n key a validator in this module can return. A test checks each one exists.
pub const ERROR_KEYS: &[&str] = &["scan.invalid.mode", "scan.invalid.threshold"];

/// Lines of scanner output that are read. Output beyond this is ignored.
pub const MAX_LINES: usize = 20_000;
/// Findings kept for display and storage, the worst first.
pub const MAX_FINDINGS: usize = 200;
/// Longest text kept from one field of a finding.
const MAX_FIELD: usize = 100;
/// Longest reason kept for a scan that did not run.
pub const MAX_NOTE: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Worst first, the order the counts are shown in.
    pub const ALL: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Unknown,
    ];

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Unknown => "unknown",
        }
    }

    /// The catalog key of the label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Critical => "scan.sev.critical",
            Self::High => "scan.sev.high",
            Self::Medium => "scan.sev.medium",
            Self::Low => "scan.sev.low",
            Self::Unknown => "scan.sev.unknown",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Critical => 0,
            Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
            Self::Unknown => 4,
        }
    }

    /// The lowest severity a rule may use: a rule on "unknown" would refuse every image.
    pub fn parse_threshold(s: &str) -> Result<Self, &'static str> {
        Self::parse(s)
            .filter(|v| *v != Self::Unknown)
            .ok_or("scan.invalid.threshold")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// No scan.
    Off,
    /// Scan, record, deploy anyway.
    Warn,
    /// Scan, and refuse the deploy when a finding reaches the threshold or the scan fails.
    Block,
}

impl Mode {
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        match s.trim() {
            "off" => Ok(Self::Off),
            "warn" => Ok(Self::Warn),
            "block" => Ok(Self::Block),
            _ => Err("scan.invalid.mode"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

/// The scan rule of one app. Off by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub mode: Mode,
    pub threshold: Severity,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            threshold: Severity::Critical,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub package: String,
    pub installed: String,
    pub fixed: String,
}

/// What the scanner found: how many of each severity, and the worst of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    counts: [u32; 5],
    pub findings: Vec<Finding>,
    /// More findings were found than `findings` holds.
    pub truncated: bool,
}

impl Report {
    pub fn from_counts(counts: [u32; 5], findings: Vec<Finding>, truncated: bool) -> Self {
        Self {
            counts,
            findings,
            truncated,
        }
    }

    pub fn count(&self, s: Severity) -> u32 {
        self.counts[s.index()]
    }

    pub fn total(&self) -> u32 {
        self.counts.iter().fold(0, |a, c| a.saturating_add(*c))
    }

    /// Findings at `threshold` or worse. "Unknown" never counts: it has no rank.
    pub fn at_or_above(&self, threshold: Severity) -> u32 {
        Severity::ALL
            .iter()
            .filter(|s| **s != Severity::Unknown && **s >= threshold)
            .fold(0u32, |a, s| a.saturating_add(self.count(*s)))
    }
}

fn valid_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
}

fn clip(s: Option<&str>) -> String {
    s.unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FIELD)
        .collect()
}

/// Reads the scanner output. Never fails: lines that are not findings are skipped.
pub fn parse_report(out: &str) -> Report {
    let mut counts = [0u32; 5];
    let mut all: Vec<Finding> = Vec::new();
    // Every line is counted: only the stored list is capped, so a refusal never rests on a part.
    for line in out.lines() {
        let mut parts = line.split('\t');
        let (Some(id), Some(sev)) = (parts.next(), parts.next()) else {
            continue;
        };
        let id = id.trim();
        if !valid_id(id) {
            continue;
        }
        let severity = Severity::parse(sev).unwrap_or(Severity::Unknown);
        let slot = &mut counts[severity.index()];
        *slot = slot.saturating_add(1);
        all.push(Finding {
            id: id.to_owned(),
            severity,
            package: clip(parts.next()),
            installed: clip(parts.next()),
            fixed: clip(parts.next()),
        });
    }
    all.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.package.cmp(&b.package))
    });
    let truncated = all.len() > MAX_FINDINGS;
    all.truncate(MAX_FINDINGS);
    Report {
        counts,
        findings: all,
        truncated,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Scanned, nothing found.
    Clean,
    /// Scanned, findings recorded, nothing refused.
    Findings,
    /// A finding reached the threshold of a blocking rule.
    Blocked,
    /// The scan could not run or its output could not be had.
    Unavailable,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Findings => "findings",
            Self::Blocked => "blocked",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "clean" => Some(Self::Clean),
            "findings" => Some(Self::Findings),
            "blocked" => Some(Self::Blocked),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }

    /// The catalog key of the label.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Clean => "scan.status.clean",
            Self::Findings => "scan.status.findings",
            Self::Blocked => "scan.status.blocked",
            Self::Unavailable => "scan.status.unavailable",
        }
    }
}

/// The decision about one scan, and everything stored about it.
#[derive(Debug, Clone)]
pub struct Scanned {
    /// `Warn` or `Block`, never `Off`: an app with no rule is not scanned.
    pub mode: Mode,
    pub threshold: Severity,
    pub status: Status,
    /// The rule would have refused the deploy and an Owner deployed it anyway.
    pub overridden: bool,
    /// The deploy must not start.
    pub refuse: bool,
    pub report: Report,
    /// Why the scan did not run, for `Unavailable`.
    pub note: String,
}

impl Scanned {
    /// One line for the deployment's error text, for operators. No scanner output beyond
    /// the counts.
    pub fn summary(&self) -> String {
        if self.status == Status::Unavailable {
            return format!("scan unavailable: {}", self.note);
        }
        format!(
            "{} finding(s) at or above {}: critical {}, high {}, medium {}, low {}",
            self.report.at_or_above(self.threshold),
            self.threshold.as_str(),
            self.report.count(Severity::Critical),
            self.report.count(Severity::High),
            self.report.count(Severity::Medium),
            self.report.count(Severity::Low),
        )
    }
}

/// Applies the rule to what the scan gave. A blocking rule also refuses when the scan could
/// not run: "block" means no deploy without a look at the image. The Owner's override lets
/// either through, and is recorded only when it changed the answer.
pub fn judge(policy: &Policy, scan: Result<Report, String>, owner_override: bool) -> Scanned {
    let (status, report, note) = match scan {
        Ok(r) => {
            let blocked = policy.mode == Mode::Block && r.at_or_above(policy.threshold) > 0;
            let status = if blocked {
                Status::Blocked
            } else if r.total() > 0 {
                Status::Findings
            } else {
                Status::Clean
            };
            (status, r, String::new())
        }
        Err(why) => (
            Status::Unavailable,
            Report::default(),
            why.chars()
                .filter(|c| !c.is_control())
                .take(MAX_NOTE)
                .collect(),
        ),
    };
    let would_refuse =
        policy.mode == Mode::Block && matches!(status, Status::Blocked | Status::Unavailable);
    Scanned {
        mode: policy.mode,
        threshold: policy.threshold,
        status,
        overridden: would_refuse && owner_override,
        refuse: would_refuse && !owner_override,
        report,
        note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    const OUT: &str = "CVE-2024-0001\tCRITICAL\topenssl\t3.0.1\t3.0.2\n\
                       CVE-2024-0002\tLOW\tzlib\t1.2\t\n\
                       GHSA-xxxx-yyyy\tHIGH\tnode-ip\t1.0\t1.1\n\
                       CVE-2024-0003\tweird\tlibc\t2\t3\n";

    fn block(th: Severity) -> Policy {
        Policy {
            mode: Mode::Block,
            threshold: th,
        }
    }

    #[test]
    fn the_output_is_counted_and_the_worst_come_first() {
        let r = parse_report(OUT);
        assert_eq!(r.count(Severity::Critical), 1);
        assert_eq!(r.count(Severity::High), 1);
        assert_eq!(r.count(Severity::Low), 1);
        assert_eq!(r.count(Severity::Unknown), 1, "an unknown word is unknown");
        assert_eq!(r.total(), 4);
        let ids: Vec<&str> = r.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "CVE-2024-0001",
                "GHSA-xxxx-yyyy",
                "CVE-2024-0002",
                "CVE-2024-0003"
            ]
        );
        assert_eq!(r.findings[0].fixed, "3.0.2");
        assert_eq!(r.findings[2].fixed, "");
    }

    #[test]
    fn lines_that_are_not_findings_are_skipped() {
        let r = parse_report(
            "2025-01-01 scanning image\n\nno tab here\n<script>\tHIGH\tx\ty\tz\n\tHIGH\ta\tb\tc\n\
             CVE-1\tHIGH\n",
        );
        assert_eq!(
            r.total(),
            1,
            "only the short line with a good id and a severity"
        );
        assert_eq!(r.findings[0].package, "");
        assert_eq!(parse_report("").total(), 0);
    }

    #[test]
    fn long_fields_are_clipped_and_control_characters_dropped() {
        let line = format!("CVE-9\tHIGH\t{}\tv\u{7}1\t\n", "p".repeat(500));
        let r = parse_report(&line);
        assert_eq!(r.findings[0].package.chars().count(), MAX_FIELD);
        assert_eq!(r.findings[0].installed, "v1");
    }

    #[test]
    fn only_the_worst_findings_are_kept_but_all_are_counted() {
        let mut text = String::new();
        for i in 0..(MAX_FINDINGS + 50) {
            text.push_str(&format!("CVE-{i}\tLOW\tp\t1\t2\n"));
        }
        text.push_str("CVE-top\tCRITICAL\tp\t1\t2\n");
        let r = parse_report(&text);
        assert_eq!(r.findings.len(), MAX_FINDINGS);
        assert!(r.truncated);
        assert_eq!(r.findings[0].id, "CVE-top");
        assert_eq!(r.total() as usize, MAX_FINDINGS + 51);
    }

    #[test]
    fn every_line_is_counted_even_past_the_line_limit() {
        let mut text = "CVE-1\tLOW\ta\tb\tc\n".repeat(MAX_LINES + 100);
        text.push_str("CVE-2\tCRITICAL\ta\tb\tc\n");
        let r = parse_report(&text);
        assert_eq!(r.total() as usize, MAX_LINES + 101);
        assert_eq!(r.at_or_above(Severity::Critical), 1);
    }

    #[test]
    fn a_threshold_counts_that_severity_and_worse_but_never_unknown() {
        let r = parse_report(OUT);
        assert_eq!(r.at_or_above(Severity::Critical), 1);
        assert_eq!(r.at_or_above(Severity::High), 2);
        assert_eq!(r.at_or_above(Severity::Medium), 2);
        assert_eq!(r.at_or_above(Severity::Low), 3);
    }

    #[test]
    fn warn_never_refuses_and_records_what_it_found() {
        let warn = Policy {
            mode: Mode::Warn,
            threshold: Severity::Low,
        };
        let s = judge(&warn, Ok(parse_report(OUT)), false);
        assert_eq!(
            (s.status, s.refuse, s.overridden),
            (Status::Findings, false, false)
        );
        let s = judge(&warn, Err("no scanner".into()), false);
        assert_eq!((s.status, s.refuse), (Status::Unavailable, false));
        let s = judge(&warn, Ok(Report::default()), false);
        assert_eq!(s.status, Status::Clean);
    }

    #[test]
    fn block_refuses_at_the_threshold_and_below_it_lets_the_deploy_through() {
        let s = judge(&block(Severity::Critical), Ok(parse_report(OUT)), false);
        assert_eq!((s.status, s.refuse), (Status::Blocked, true));
        let only_low = parse_report("CVE-1\tLOW\ta\tb\tc\n");
        let s = judge(&block(Severity::High), Ok(only_low), false);
        assert_eq!((s.status, s.refuse), (Status::Findings, false));
        let s = judge(&block(Severity::Low), Ok(Report::default()), false);
        assert_eq!((s.status, s.refuse), (Status::Clean, false));
    }

    #[test]
    fn a_blocking_rule_fails_closed_when_the_scan_cannot_run() {
        let s = judge(&block(Severity::High), Err("timed out".into()), false);
        assert_eq!((s.status, s.refuse), (Status::Unavailable, true));
        assert_eq!(s.note, "timed out");
        assert!(s.summary().contains("timed out"));
    }

    #[test]
    fn an_override_lets_a_refusal_through_and_is_recorded_only_then() {
        let s = judge(&block(Severity::Critical), Ok(parse_report(OUT)), true);
        assert_eq!(
            (s.status, s.refuse, s.overridden),
            (Status::Blocked, false, true)
        );
        let s = judge(&block(Severity::Critical), Err("x".into()), true);
        assert_eq!((s.refuse, s.overridden), (false, true));
        let clean = judge(&block(Severity::Critical), Ok(Report::default()), true);
        assert!(!clean.overridden, "nothing was overridden");
    }

    #[test]
    fn the_summary_names_the_counts_and_never_a_finding() {
        let s = judge(&block(Severity::High), Ok(parse_report(OUT)), false);
        assert_eq!(
            s.summary(),
            "2 finding(s) at or above high: critical 1, high 1, medium 0, low 1"
        );
    }

    #[test]
    fn a_long_note_is_cut() {
        let s = judge(&block(Severity::High), Err("x".repeat(2000)), false);
        assert_eq!(s.note.chars().count(), MAX_NOTE);
    }

    #[test]
    fn the_rule_form_is_checked() {
        assert_eq!(Mode::parse(" warn "), Ok(Mode::Warn));
        assert_eq!(Mode::parse("block"), Ok(Mode::Block));
        assert_eq!(Mode::parse("off"), Ok(Mode::Off));
        for bad in ["", "on", "BLOCK", "warn;"] {
            assert_eq!(Mode::parse(bad), Err("scan.invalid.mode"), "{bad}");
        }
        assert_eq!(Severity::parse_threshold("High"), Ok(Severity::High));
        for bad in ["unknown", "", "severe", "9"] {
            assert_eq!(
                Severity::parse_threshold(bad),
                Err("scan.invalid.threshold"),
                "{bad}"
            );
        }
        assert_eq!(Policy::default().mode, Mode::Off);
    }

    #[test]
    fn status_and_severity_round_trip_through_their_names() {
        for s in [
            Status::Clean,
            Status::Findings,
            Status::Blocked,
            Status::Unavailable,
        ] {
            assert_eq!(Status::parse(s.as_str()), Some(s));
        }
        for s in Severity::ALL {
            assert_eq!(Severity::parse(s.as_str()), Some(s));
        }
        assert_eq!(Status::parse("other"), None);
    }

    #[test]
    fn parsing_never_panics_on_odd_input() {
        for text in [
            "\t\t\t\t\n",
            "\u{0}\tHIGH\n",
            "CVE-1\t\u{202e}HIGH\ta\n",
            "é\tHIGH\ta\n",
            &"\t".repeat(10_000),
            &"x".repeat(100_000),
        ] {
            let r = parse_report(text);
            assert!(r.findings.len() <= MAX_FINDINGS);
        }
    }

    #[test]
    fn every_error_key_is_translated() {
        let ar = parse(AR_JSON).unwrap();
        let en = parse(EN_JSON).unwrap();
        for k in ERROR_KEYS {
            assert!(ar.contains_key(*k) && en.contains_key(*k), "{k}");
        }
    }
}
