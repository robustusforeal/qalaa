//! Scheduled jobs of an app: what a valid job is, and how a run's output is kept. Pure
//! functions; the database side is `jobs_store`.

#[cfg(feature = "db")]
pub mod store;

use crate::cron::{Cron, INVALID, Zone, next_run};

/// The last this many bytes of a run's output are kept.
pub const OUTPUT_KEEP: usize = 64 * 1024;
/// Runs kept per job; older ones are deleted when a run finishes.
pub const RUNS_KEEP: i64 = 20;
pub const COMMAND_MAX: usize = 4000;

/// What the form posts.
#[derive(Debug, Clone, Default)]
pub struct JobInput {
    pub name: String,
    pub cron: String,
    pub timezone: String,
    pub command: String,
}

/// Checked input and the first run time (unix seconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    pub name: String,
    pub cron: String,
    pub timezone: String,
    pub command: String,
    pub first_run: i64,
}

pub fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " _.-".contains(c))
}

/// Browsers send a textarea with `\r\n` line ends. Shell text wants `\n`.
pub fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// A command is shell text run by `sh -c` inside the app's container, so it may hold
/// anything a shell accepts, but not NUL or other control characters apart from newline
/// and tab, and not more than `COMMAND_MAX` bytes.
pub fn valid_command(s: &str) -> bool {
    !s.trim().is_empty()
        && s.len() <= COMMAND_MAX
        && s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t')
}

/// Validates the form. The error is an i18n key. `now` is unix seconds.
pub fn validate(i: &JobInput, now: i64) -> Result<JobSpec, &'static str> {
    let name = i.name.trim();
    if !valid_name(name) {
        return Err("jobs.invalid.name");
    }
    let cron_text = i.cron.split_whitespace().collect::<Vec<_>>().join(" ");
    let cron = Cron::parse(&cron_text)?;
    let zone_text = if i.timezone.trim().is_empty() {
        "UTC"
    } else {
        i.timezone.trim()
    };
    let zone = Zone::parse(zone_text)?;
    // Kept exactly as typed: a trailing space or backslash can be part of the shell syntax.
    let command = i.command.as_str();
    if !valid_command(command) {
        return Err("jobs.invalid.command");
    }
    let first_run = next_run(&cron, zone, now).ok_or(INVALID)?;
    Ok(JobSpec {
        name: name.to_owned(),
        cron: cron_text,
        timezone: zone_text.to_owned(),
        command: command.to_owned(),
        first_run,
    })
}

/// The next run of a stored job after `after`. `None` when the stored text no longer
/// parses (the caller then disables the job).
pub fn next_after(cron: &str, timezone: &str, after: i64) -> Option<i64> {
    next_run(&Cron::parse(cron).ok()?, Zone::parse(timezone).ok()?, after)
}

/// The last `OUTPUT_KEEP` bytes, cut at a character boundary, with control characters
/// other than newline and tab replaced so the text is safe to store and show.
pub fn keep_output(raw: &str) -> String {
    let mut start = raw.len().saturating_sub(OUTPUT_KEEP);
    while !raw.is_char_boundary(start) {
        start += 1;
    }
    raw[start..]
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_767_225_600;

    fn input(name: &str, cron: &str, zone: &str, command: &str) -> JobInput {
        JobInput {
            name: name.into(),
            cron: cron.into(),
            timezone: zone.into(),
            command: command.into(),
        }
    }

    #[test]
    fn a_good_job_gets_its_first_run() {
        let s = validate(
            &input(" nightly ", " 30  3 * * * ", "", " rake cleanup "),
            T0,
        )
        .unwrap();
        assert_eq!(s.name, "nightly");
        assert_eq!(s.cron, "30 3 * * *");
        assert_eq!(s.timezone, "UTC");
        assert_eq!(s.command, " rake cleanup ", "the command is kept as typed");
        assert_eq!(s.first_run, T0 + 3 * 3600 + 30 * 60);
    }

    #[test]
    fn each_bad_part_names_its_own_error() {
        let ok = ("nightly", "0 3 * * *", "UTC", "ls");
        let run =
            |n: &str, c: &str, z: &str, m: &str| validate(&input(n, c, z, m), T0).unwrap_err();
        assert_eq!(run("", ok.1, ok.2, ok.3), "jobs.invalid.name");
        assert_eq!(run("-x", ok.1, ok.2, ok.3), "jobs.invalid.name");
        assert_eq!(run("a;b", ok.1, ok.2, ok.3), "jobs.invalid.name");
        assert_eq!(run(ok.0, "61 * * * *", ok.2, ok.3), "jobs.invalid.cron");
        assert_eq!(run(ok.0, "0 0 31 2 *", ok.2, ok.3), "jobs.invalid.cron");
        assert_eq!(run(ok.0, ok.1, "Mars/Base", ok.3), "jobs.invalid.timezone");
        assert_eq!(run(ok.0, ok.1, ok.2, "   "), "jobs.invalid.command");
        assert_eq!(run(ok.0, ok.1, ok.2, "a\0b"), "jobs.invalid.command");
        assert_eq!(
            run(ok.0, ok.1, ok.2, &"x".repeat(COMMAND_MAX + 1)),
            "jobs.invalid.command"
        );
    }

    #[test]
    fn form_line_breaks_become_plain_newlines() {
        let typed = normalize_newlines("echo one\r\necho two\recho three");
        assert_eq!(typed, "echo one\necho two\necho three");
        assert!(valid_command(&typed));
        assert!(
            !valid_command("echo one\r\necho two"),
            "raw CRLF is still refused"
        );
    }

    #[test]
    fn a_trailing_escape_survives_validation() {
        let i = input("n", "0 3 * * *", "UTC", "printf x\\ ");
        assert_eq!(validate(&i, T0).unwrap().command, "printf x\\ ");
    }

    #[test]
    fn a_multi_line_command_is_allowed() {
        assert!(valid_command("cd /app\n./bin/task --now\n"));
        assert!(!valid_command("echo \u{7}"));
    }

    #[test]
    fn output_keeps_the_tail_on_a_character_boundary() {
        let long = format!("{}{}", "é".repeat(OUTPUT_KEEP), "end");
        let kept = keep_output(&long);
        assert!(kept.len() <= OUTPUT_KEEP);
        assert!(kept.ends_with("end"));
        assert_eq!(keep_output("short\ttext\n"), "short\ttext\n");
        assert_eq!(keep_output("a\u{1b}[31mb"), "a [31mb");
    }

    #[test]
    fn a_stored_job_that_no_longer_parses_has_no_next_run() {
        assert_eq!(next_after("0 3 * * *", "UTC", T0), Some(T0 + 3 * 3600));
        assert_eq!(next_after("nonsense", "UTC", T0), None);
        assert_eq!(next_after("0 3 * * *", "nowhere", T0), None);
    }
}
