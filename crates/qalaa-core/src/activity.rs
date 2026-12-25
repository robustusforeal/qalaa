//! The activity feed over the audit log, and its CSV form. The parts that touch no
//! database are plain functions so they are tested directly.

pub const OUTCOMES: [&str; 3] = ["success", "denied", "failure"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityRow {
    pub id: i64,
    pub at: String,
    pub actor_kind: String,
    pub actor_id: String,
    pub actor_role: Option<String>,
    /// The username, or the token name, when the actor still exists.
    pub actor_name: Option<String>,
    /// The `detail` object as JSON text. Never part of the CSV.
    pub detail: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
}

/// One CSV cell. A cell that a spreadsheet would run as a formula gets a leading quote,
/// and a cell with a comma, quote or line break is quoted.
pub fn csv_cell(s: &str) -> String {
    let guarded = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

/// The feed as CSV with a fixed header. The detail column is never exported.
pub fn to_csv(rows: &[ActivityRow]) -> String {
    let header = "id,at,actor_kind,actor_id,actor_role,action,resource,outcome\r\n";
    format!("{header}{}", csv_rows(rows))
}

/// The lines of `to_csv` without the header, for an export written in batches.
pub fn csv_rows(rows: &[ActivityRow]) -> String {
    let mut out = String::new();
    for r in rows {
        let id = r.id.to_string();
        let cells = [
            id.as_str(),
            &r.at,
            &r.actor_kind,
            &r.actor_id,
            r.actor_role.as_deref().unwrap_or(""),
            &r.action,
            &r.resource,
            &r.outcome,
        ];
        let line: Vec<String> = cells.iter().map(|c| csv_cell(c)).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

/// A filter value from a query string: one of the three outcomes, or none.
pub fn parse_outcome(raw: Option<&str>) -> Option<&'static str> {
    OUTCOMES.into_iter().find(|o| Some(*o) == raw)
}

/// A date filter value: `YYYY-MM-DD` and a real calendar day, or none. Returned as the
/// same text, so only a checked value ever reaches the query.
pub fn parse_date(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    let b = raw.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !digits(0..4)
        || !digits(5..7)
        || !digits(8..10)
    {
        return None;
    }
    let (y, m, d): (u32, u32, u32) = (
        raw[0..4].parse().ok()?,
        raw[5..7].parse().ok()?,
        raw[8..10].parse().ok()?,
    );
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (y >= 1970 && (1..=days).contains(&d)).then(|| raw.to_owned())
}

/// A row id from a query string: a positive number, or none.
pub fn parse_before(raw: Option<&str>) -> Option<i64> {
    raw?.parse().ok().filter(|n| *n > 0)
}

const MAX_FILTER_TEXT: usize = 64;

/// An action filter: a lower-case name made of letters, digits, `_` and `.`, starting with
/// a letter or a digit (`2fa.enrol` is an action). A trailing `.` makes it a prefix, so
/// `deploy.` matches every `deploy.*` action.
pub fn parse_action(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim();
    let ok = (1..=MAX_FILTER_TEXT).contains(&raw.len())
        && raw.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.'));
    ok.then(|| raw.to_owned())
}

/// An actor filter: the exact actor id, made of letters, digits, `-`, `_`, `.` and `:`.
pub fn parse_actor(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim();
    let ok = (1..=MAX_FILTER_TEXT).contains(&raw.len())
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'));
    ok.then(|| raw.to_owned())
}

/// The checked filter of the feed. Built from query values by `Filter::parse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub outcome: Option<&'static str>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub before: Option<i64>,
    pub action: Option<String>,
    pub actor: Option<String>,
}

impl Filter {
    pub fn parse(
        outcome: Option<&str>,
        from: Option<&str>,
        to: Option<&str>,
        before: Option<&str>,
        action: Option<&str>,
        actor: Option<&str>,
    ) -> Self {
        Self {
            outcome: parse_outcome(outcome),
            from: parse_date(from),
            to: parse_date(to),
            before: parse_before(before),
            action: parse_action(action),
            actor: parse_actor(actor),
        }
    }

    /// The action as (exact name, prefix): at most one is set.
    pub fn action_match(&self) -> (Option<&str>, Option<&str>) {
        match self.action.as_deref() {
            Some(a) if a.ends_with('.') => (None, Some(a)),
            other => (other, None),
        }
    }

    /// The filter as a query string (with a leading `?`, or empty). `before` is left out
    /// unless the caller passes the next page's id.
    pub fn query(&self, before: Option<i64>) -> String {
        let mut parts = Vec::new();
        if let Some(o) = self.outcome {
            parts.push(format!("outcome={o}"));
        }
        if let Some(f) = &self.from {
            parts.push(format!("from={f}"));
        }
        if let Some(t) = &self.to {
            parts.push(format!("to={t}"));
        }
        // Both are limited to letters, digits and `_ . - :`, so they need no escaping.
        if let Some(a) = &self.action {
            parts.push(format!("action={a}"));
        }
        if let Some(a) = &self.actor {
            parts.push(format!("actor={a}"));
        }
        if let Some(b) = before {
            parts.push(format!("before={b}"));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("?{}", parts.join("&"))
        }
    }
}

#[cfg(feature = "db")]
pub async fn list(
    pool: &sqlx::PgPool,
    limit: i64,
    f: &Filter,
) -> Result<Vec<ActivityRow>, sqlx::Error> {
    type R = (
        i64,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        String,
        Option<String>,
        String,
    );
    let (exact, prefix) = f.action_match();
    let rows: Vec<R> = sqlx::query_as(
        "SELECT id, to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), \
                actor_kind, actor_id, actor_role, action, resource, outcome, \
                CASE actor_kind \
                    WHEN 'user' THEN (SELECT username FROM users WHERE id::text = actor_id) \
                    WHEN 'token' THEN (SELECT name FROM api_tokens WHERE id::text = actor_id) \
                END, detail::text \
         FROM audit_log WHERE ($2::text IS NULL OR outcome = $2) \
           AND ($3::bigint IS NULL OR id < $3) \
           AND ($4::text IS NULL OR at >= ($4::date)::timestamp AT TIME ZONE 'UTC') \
           AND ($5::text IS NULL OR at < (($5::date) + 1)::timestamp AT TIME ZONE 'UTC') \
           AND ($6::text IS NULL OR action = $6) \
           AND ($7::text IS NULL OR left(action, length($7)) = $7) \
           AND ($8::text IS NULL OR actor_id = $8) \
         ORDER BY id DESC LIMIT $1",
    )
    .bind(limit)
    .bind(f.outcome)
    .bind(f.before)
    .bind(f.from.as_deref())
    .bind(f.to.as_deref())
    .bind(exact)
    .bind(prefix)
    .bind(f.actor.as_deref())
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ActivityRow {
            id: r.0,
            at: r.1,
            actor_kind: r.2,
            actor_id: r.3,
            actor_role: r.4,
            action: r.5,
            resource: r.6,
            outcome: r.7,
            actor_name: r.8,
            detail: r.9,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(resource: &str) -> ActivityRow {
        ActivityRow {
            id: 7,
            at: "2026-12-13T10:00:00Z".into(),
            actor_kind: "user".into(),
            actor_id: "u1".into(),
            actor_role: None,
            actor_name: None,
            detail: "{}".into(),
            action: String::from("deploy"),
            resource: resource.into(),
            outcome: "success".into(),
        }
    }

    #[test]
    fn formula_cells_are_neutralised() {
        for bad in ["=1+1", "+1", "-1", "@SUM(A1)"] {
            assert!(csv_cell(bad).starts_with('\''), "{bad}");
        }
    }

    #[test]
    fn commas_quotes_and_breaks_are_quoted() {
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("a\nb"), "\"a\nb\"");
        assert_eq!(csv_cell("plain"), "plain");
    }

    #[test]
    fn the_csv_has_a_header_and_one_line_per_row() {
        let csv = to_csv(&[row("apps/1"), row("=cmd")]);
        let lines: Vec<&str> = csv.split("\r\n").collect();
        assert_eq!(
            lines[0],
            "id,at,actor_kind,actor_id,actor_role,action,resource,outcome"
        );
        assert_eq!(
            lines[1],
            "7,2026-12-13T10:00:00Z,user,u1,,deploy,apps/1,success"
        );
        assert!(lines[2].contains("'=cmd"));
        assert_eq!(lines.len(), 4);
    }

    #[test]
    fn only_known_outcomes_filter() {
        assert_eq!(parse_outcome(Some("denied")), Some("denied"));
        assert_eq!(parse_outcome(Some("x' OR 1=1")), None);
        assert_eq!(parse_outcome(None), None);
    }

    #[test]
    fn only_real_calendar_days_filter() {
        assert_eq!(
            parse_date(Some("2026-02-28")).as_deref(),
            Some("2026-02-28")
        );
        assert_eq!(
            parse_date(Some("2024-02-29")).as_deref(),
            Some("2024-02-29")
        );
        for bad in [
            "2026-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-1-1",
            "x'; --",
            "",
            "2026-04-31",
        ] {
            assert_eq!(parse_date(Some(bad)), None, "{bad}");
        }
        assert_eq!(parse_date(None), None);
    }

    #[test]
    fn before_must_be_a_positive_number() {
        assert_eq!(parse_before(Some("42")), Some(42));
        for bad in ["0", "-3", "4 OR 1=1", ""] {
            assert_eq!(parse_before(Some(bad)), None, "{bad}");
        }
    }

    #[test]
    fn the_query_string_keeps_only_checked_values() {
        let f = Filter::parse(
            Some("denied"),
            Some("2026-12-01"),
            Some("nope"),
            Some("9"),
            None,
            None,
        );
        assert_eq!(f.query(None), "?outcome=denied&from=2026-12-01");
        assert_eq!(f.query(Some(5)), "?outcome=denied&from=2026-12-01&before=5");
        assert_eq!(Filter::default().query(None), "");
    }

    #[test]
    fn an_action_is_a_lower_case_name_or_a_prefix_ending_in_a_dot() {
        assert_eq!(
            parse_action(Some("deploy.start")).as_deref(),
            Some("deploy.start")
        );
        assert_eq!(parse_action(Some(" deploy. ")).as_deref(), Some("deploy."));
        for bad in [
            "",
            ".deploy",
            "_deploy",
            "Deploy.start",
            "deploy start",
            "deploy%",
            "a'; DROP TABLE audit_log; --",
            "dép",
            &"a".repeat(65),
        ] {
            assert_eq!(parse_action(Some(bad)), None, "{bad}");
        }
        // Existing actions start with a digit too, as a name and as a prefix.
        assert_eq!(
            parse_action(Some("2fa.enrol")).as_deref(),
            Some("2fa.enrol")
        );
        assert_eq!(parse_action(Some("2fa.")).as_deref(), Some("2fa."));
        let f = Filter::parse(None, None, None, None, Some("2fa."), None);
        assert_eq!(f.action_match(), (None, Some("2fa.")));
        assert_eq!(f.query(None), "?action=2fa.");
        // Underscore is a legal name character and special in LIKE; no LIKE is ever used.
        assert!(parse_action(Some("app.secret_set")).is_some());
        assert_eq!(parse_action(None), None);
    }

    #[test]
    fn an_actor_is_an_id_with_a_conservative_charset() {
        let id = "0b9f3c1e-5d3a-4a52-9a1c-5a0d7a2f9c11";
        assert_eq!(parse_actor(Some(id)).as_deref(), Some(id));
        assert_eq!(parse_actor(Some("anonymous")).as_deref(), Some("anonymous"));
        for bad in ["", "a b", "a%", "a'b", "a;b", "a/b", &"a".repeat(65)] {
            assert_eq!(parse_actor(Some(bad)), None, "{bad}");
        }
    }

    #[test]
    fn a_trailing_dot_means_prefix_and_anything_else_means_exact() {
        let f = |a| Filter::parse(None, None, None, None, Some(a), None);
        assert_eq!(f("deploy.").action_match(), (None, Some("deploy.")));
        assert_eq!(
            f("deploy.start").action_match(),
            (Some("deploy.start"), None)
        );
        assert_eq!(Filter::default().action_match(), (None, None));
    }

    #[test]
    fn the_query_string_keeps_action_and_actor_and_drops_bad_ones() {
        let f = Filter::parse(
            Some("success"),
            None,
            None,
            None,
            Some("deploy."),
            Some("u-1"),
        );
        assert_eq!(f.query(None), "?outcome=success&action=deploy.&actor=u-1");
        assert_eq!(
            f.query(Some(5)),
            "?outcome=success&action=deploy.&actor=u-1&before=5"
        );
        let bad = Filter::parse(None, None, None, None, Some("x y"), Some("a&b=c"));
        assert_eq!(bad.query(None), "");
    }
}
