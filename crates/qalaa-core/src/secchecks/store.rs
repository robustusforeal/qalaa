//! The latest result of every server security check, in Postgres.

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::secchecks::{Check, Status};

/// A server is checked again when its last check is older than this.
pub const EVERY_SECS: i64 = 6 * 3600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub id: String,
    pub status: Status,
    pub detail: String,
    /// Unix seconds.
    pub checked_at: i64,
}

pub async fn load(pool: &PgPool, server: Uuid) -> Result<Vec<Stored>, sqlx::Error> {
    sqlx::query(
        "SELECT check_id, status, detail, EXTRACT(EPOCH FROM checked_at)::BIGINT AS at
           FROM security_checks WHERE server_id = $1",
    )
    .bind(server)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        let status: String = r.try_get("status")?;
        Ok(Stored {
            id: r.try_get("check_id")?,
            status: Status::parse(&status).ok_or_else(|| sqlx::Error::Decode("status".into()))?,
            detail: r.try_get("detail")?,
            checked_at: r.try_get("at")?,
        })
    })
    .collect()
}

/// Replaces the stored results with `checks` and returns the ones that turned from pass
/// to warn compared with what was stored before. The first run has nothing to compare
/// with, so it reports no turn.
pub async fn save(
    pool: &PgPool,
    server: Uuid,
    checks: &[Check],
) -> Result<Vec<&'static str>, sqlx::Error> {
    let before: Vec<(String, Status)> = load(pool, server)
        .await?
        .into_iter()
        .map(|s| (s.id, s.status))
        .collect();
    let mut tx = pool.begin().await?;
    for c in checks {
        sqlx::query(
            "INSERT INTO security_checks (server_id, check_id, status, detail)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (server_id, check_id)
             DO UPDATE SET status = $3, detail = $4, checked_at = now()",
        )
        .bind(server)
        .bind(c.id)
        .bind(c.status.as_str())
        .bind(c.detail.chars().take(600).collect::<String>())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(crate::secchecks::newly_warn(&before, checks))
}

/// Servers never checked, or last checked before `before` (unix seconds).
pub async fn due_servers(pool: &PgPool, before: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT s.id FROM servers s
           LEFT JOIN (SELECT server_id, max(checked_at) AS last FROM security_checks
                       GROUP BY server_id) c ON c.server_id = s.id
          WHERE c.last IS NULL OR c.last < to_timestamp($1::double precision)",
    )
    .bind(before as f64)
    .fetch_all(pool)
    .await
}
