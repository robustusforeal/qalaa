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
    let mut out = String::from("id,at,actor_kind,actor_id,actor_role,action,resource,outcome\r\n");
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

#[cfg(feature = "db")]
pub async fn list(
    pool: &sqlx::PgPool,
    limit: i64,
    outcome: Option<&str>,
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
    );
    let rows: Vec<R> = sqlx::query_as(
        "SELECT id, to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), \
                actor_kind, actor_id, actor_role, action, resource, outcome \
         FROM audit_log WHERE ($2::text IS NULL OR outcome = $2) ORDER BY id DESC LIMIT $1",
    )
    .bind(limit)
    .bind(outcome)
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
            action: "app.deploy".into(),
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
            "7,2026-12-13T10:00:00Z,user,u1,,app.deploy,apps/1,success"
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
}
