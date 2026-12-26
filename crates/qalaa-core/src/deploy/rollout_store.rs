//! The row of a gradual rollout: one per app, from the moment the new container shares
//! traffic until it is promoted or aborted.

use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rollout {
    pub app: Uuid,
    pub deployment: Uuid,
    pub container: String,
    pub digest: String,
    /// Share of the requests that go to the new container, 1 to 99.
    pub percent: u8,
    /// The same client address keeps reaching the same version.
    pub sticky: bool,
}

const COLS: &str = "app_id, deployment_id, container, digest, percent, sticky";

fn rollout_of(r: &PgRow) -> Result<Rollout, sqlx::Error> {
    let percent: i16 = r.try_get("percent")?;
    Ok(Rollout {
        app: r.try_get("app_id")?,
        deployment: r.try_get("deployment_id")?,
        container: r.try_get("container")?,
        digest: r.try_get("digest")?,
        percent: u8::try_from(percent).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        sticky: r.try_get("sticky")?,
    })
}

pub async fn get(pool: &PgPool, app: Uuid) -> Result<Option<Rollout>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM rollouts WHERE app_id = $1"
    )))
    .bind(app)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(rollout_of)
    .transpose()
}

/// Removes and returns the row in one statement, so of a promote and an abort that race
/// only one acts.
pub async fn take(pool: &PgPool, app: Uuid) -> Result<Option<Rollout>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM rollouts WHERE app_id = $1 RETURNING {COLS}"
    )))
    .bind(app)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(rollout_of)
    .transpose()
}

pub async fn insert(pool: &PgPool, r: &Rollout) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO rollouts (app_id, deployment_id, container, digest, percent, sticky)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(r.app)
    .bind(r.deployment)
    .bind(&r.container)
    .bind(&r.digest)
    .bind(i16::from(r.percent))
    .bind(r.sticky)
    .execute(pool)
    .await?;
    Ok(())
}

/// False when the app has no rollout.
pub async fn set_percent(pool: &PgPool, app: Uuid, percent: u8) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("UPDATE rollouts SET percent = $2 WHERE app_id = $1")
            .bind(app)
            .bind(i16::from(percent))
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}
