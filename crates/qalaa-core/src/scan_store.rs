//! Persistence of the scan rule of an app and of what each deployment's scan found. A missing
//! rule row means the app is not scanned. All queries use placeholders.

use sqlx::types::Json;
use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use crate::scan::{Finding, Mode, Policy, Report, Scanned, Severity, Status};

fn decode<E: std::error::Error + Send + Sync + 'static>(e: E) -> sqlx::Error {
    sqlx::Error::Decode(Box::new(e))
}

fn bad(what: &str) -> sqlx::Error {
    sqlx::Error::Decode(format!("unknown stored {what}").into())
}

fn mode_of(s: &str) -> Result<Mode, sqlx::Error> {
    Mode::parse(s).map_err(|_| bad("scan mode"))
}

fn threshold_of(s: &str) -> Result<Severity, sqlx::Error> {
    Severity::parse_threshold(s).map_err(|_| bad("scan threshold"))
}

pub async fn get_policy(pool: &PgPool, app: Uuid) -> Result<Policy, sqlx::Error> {
    let Some(r) = sqlx::query("SELECT mode, threshold FROM scan_policies WHERE app_id = $1")
        .bind(app)
        .fetch_optional(pool)
        .await?
    else {
        return Ok(Policy::default());
    };
    let (mode, threshold): (String, String) = (r.try_get("mode")?, r.try_get("threshold")?);
    Ok(Policy {
        mode: mode_of(&mode)?,
        threshold: threshold_of(&threshold)?,
    })
}

/// False when the app does not exist. The values were validated by the caller.
pub async fn set_policy(pool: &PgPool, app: Uuid, p: &Policy) -> Result<bool, sqlx::Error> {
    let saved = sqlx::query(
        "INSERT INTO scan_policies (app_id, mode, threshold) VALUES ($1, $2, $3)
         ON CONFLICT (app_id) DO UPDATE SET mode = $2, threshold = $3",
    )
    .bind(app)
    .bind(p.mode.as_str())
    .bind(p.threshold.as_str())
    .execute(pool)
    .await;
    match saved {
        Ok(_) => Ok(true),
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_foreign_key_violation()) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// What the scan of one deployment recorded.
#[derive(Debug, Clone)]
pub struct StoredScan {
    pub deployment: Uuid,
    pub mode: Mode,
    pub threshold: Severity,
    pub status: Status,
    pub overridden: bool,
    pub report: Report,
    pub note: String,
    /// When the scan was recorded, UTC.
    pub scanned: String,
}

/// Records the scan of a deployment. Called after the deployment's result was saved, and
/// only once: a second call for the same deployment keeps the first record.
pub async fn save_result(
    pool: &PgPool,
    deployment: Uuid,
    app: Uuid,
    s: &Scanned,
) -> Result<(), sqlx::Error> {
    let count = |sev| i32::try_from(s.report.count(sev)).unwrap_or(i32::MAX);
    sqlx::query(
        "INSERT INTO deployment_scans (deployment_id, app_id, mode, threshold, status, overridden,
                critical, high, medium, low, unknown, findings, truncated, note)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (deployment_id) DO NOTHING",
    )
    .bind(deployment)
    .bind(app)
    .bind(s.mode.as_str())
    .bind(s.threshold.as_str())
    .bind(s.status.as_str())
    .bind(s.overridden)
    .bind(count(Severity::Critical))
    .bind(count(Severity::High))
    .bind(count(Severity::Medium))
    .bind(count(Severity::Low))
    .bind(count(Severity::Unknown))
    .bind(Json(&s.report.findings))
    .bind(s.report.truncated)
    .bind(&s.note)
    .execute(pool)
    .await
    .map(drop)
}

fn stored_of(r: &PgRow) -> Result<StoredScan, sqlx::Error> {
    let n = |col: &str| -> Result<u32, sqlx::Error> {
        u32::try_from(r.try_get::<i32, _>(col)?).map_err(decode)
    };
    let counts = [
        n("critical")?,
        n("high")?,
        n("medium")?,
        n("low")?,
        n("unknown")?,
    ];
    let findings: Json<Vec<Finding>> = r.try_get("findings")?;
    let (mode, threshold, status): (String, String, String) = (
        r.try_get("mode")?,
        r.try_get("threshold")?,
        r.try_get("status")?,
    );
    Ok(StoredScan {
        deployment: r.try_get("deployment_id")?,
        mode: mode_of(&mode)?,
        threshold: threshold_of(&threshold)?,
        status: Status::parse(&status).ok_or_else(|| bad("scan status"))?,
        overridden: r.try_get("overridden")?,
        report: Report::from_counts(counts, findings.0, r.try_get("truncated")?),
        note: r.try_get("note")?,
        scanned: r.try_get("scanned")?,
    })
}

macro_rules! scan_select {
    ($tail:literal) => {
        concat!(
            "SELECT deployment_id, mode, threshold, status, overridden, critical, high, medium, ",
            "low, unknown, findings, truncated, note, ",
            "to_char(scanned_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS scanned ",
            "FROM deployment_scans ",
            $tail
        )
    };
}

/// The scan of one deployment, if it was scanned.
pub async fn get_result(
    pool: &PgPool,
    deployment: Uuid,
) -> Result<Option<StoredScan>, sqlx::Error> {
    sqlx::query(scan_select!("WHERE deployment_id = $1"))
        .bind(deployment)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(stored_of)
        .transpose()
}

/// The scans of the app's newest deployments, newest first.
pub async fn list_for_app(
    pool: &PgPool,
    app: Uuid,
    limit: i64,
) -> Result<Vec<StoredScan>, sqlx::Error> {
    sqlx::query(scan_select!(
        "WHERE app_id = $1 ORDER BY scanned_at DESC LIMIT $2"
    ))
    .bind(app)
    .bind(limit)
    .fetch_all(pool)
    .await?
    .iter()
    .map(stored_of)
    .collect()
}
