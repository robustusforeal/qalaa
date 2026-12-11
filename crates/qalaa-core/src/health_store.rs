//! Per-app health check settings, read at deploy time and edited from the app page.

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::deploy::Expect;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthSettings {
    pub enabled: bool,
    pub path: String,
    pub expect: Expect,
    pub timeout_secs: u32,
}

pub async fn get(pool: &PgPool, app: Uuid) -> Result<Option<HealthSettings>, sqlx::Error> {
    let Some(r) = sqlx::query(
        "SELECT health_enabled, health_path, health_expect, health_timeout_secs \
         FROM apps WHERE id = $1",
    )
    .bind(app)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    let expect: String = r.try_get("health_expect")?;
    let secs: i32 = r.try_get("health_timeout_secs")?;
    Ok(Some(HealthSettings {
        enabled: r.try_get("health_enabled")?,
        path: r.try_get("health_path")?,
        expect: Expect::parse(&expect).map_err(|e| sqlx::Error::Decode(e.into()))?,
        timeout_secs: u32::try_from(secs).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
    }))
}

/// Returns false when the app does not exist. The values were validated by the caller.
pub async fn save(pool: &PgPool, app: Uuid, s: &HealthSettings) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE apps SET health_enabled = $2, health_path = $3, health_expect = $4, \
         health_timeout_secs = $5 WHERE id = $1",
    )
    .bind(app)
    .bind(s.enabled)
    .bind(&s.path)
    .bind(s.expect.as_str())
    .bind(i32::try_from(s.timeout_secs).unwrap_or(60))
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}
