//! Per-app automatic rollback settings, read when a deploy succeeds and edited from the app
//! page. A missing row means the feature is off.

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::autorollback::Watch;

pub async fn get(pool: &PgPool, app: Uuid) -> Result<Watch, sqlx::Error> {
    let Some(r) = sqlx::query(
        "SELECT enabled, watch_secs, fail_percent FROM auto_rollback WHERE app_id = $1",
    )
    .bind(app)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(Watch::default());
    };
    let (secs, percent): (i32, i16) = (r.try_get("watch_secs")?, r.try_get("fail_percent")?);
    let decode = |e| sqlx::Error::Decode(Box::new(e));
    Ok(Watch {
        enabled: r.try_get("enabled")?,
        watch_secs: u32::try_from(secs).map_err(decode)?,
        fail_percent: u8::try_from(percent).map_err(decode)?,
    })
}

/// False when the app does not exist. The values were validated by the caller.
pub async fn set(pool: &PgPool, app: Uuid, w: &Watch) -> Result<bool, sqlx::Error> {
    let saved = sqlx::query(
        "INSERT INTO auto_rollback (app_id, enabled, watch_secs, fail_percent)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (app_id) DO UPDATE SET enabled = $2, watch_secs = $3, fail_percent = $4",
    )
    .bind(app)
    .bind(w.enabled)
    .bind(i32::try_from(w.watch_secs).unwrap_or(300))
    .bind(i16::from(w.fail_percent))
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

/// One watch in progress, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    pub app: Uuid,
    pub deployment: Uuid,
    pub container: String,
    pub digest: String,
    /// The settings as they were when the watch started.
    pub watch: Watch,
    /// Seconds since it started, by the database's clock.
    pub elapsed_secs: u64,
}

/// Stores the watch of a deploy that just succeeded, replacing the app's older one.
pub async fn start_watch(pool: &PgPool, w: &Watched) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auto_rollback_watches
             (app_id, deployment_id, container, digest, watch_secs, fail_percent)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (app_id) DO UPDATE SET deployment_id = $2, container = $3, digest = $4,
             watch_secs = $5, fail_percent = $6, started_at = now()",
    )
    .bind(w.app)
    .bind(w.deployment)
    .bind(&w.container)
    .bind(&w.digest)
    .bind(i32::try_from(w.watch.watch_secs).unwrap_or(300))
    .bind(i16::from(w.watch.fail_percent))
    .execute(pool)
    .await?;
    Ok(())
}

/// Removes the watch of this deployment. A newer deploy's watch of the same app stays.
pub async fn end_watch(pool: &PgPool, deployment: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM auto_rollback_watches WHERE deployment_id = $1")
        .bind(deployment)
        .execute(pool)
        .await?;
    Ok(())
}

/// Every watch that was in progress when the panel stopped.
pub async fn watches(pool: &PgPool) -> Result<Vec<Watched>, sqlx::Error> {
    sqlx::query(
        "SELECT app_id, deployment_id, container, digest, watch_secs, fail_percent,
                greatest(extract(epoch FROM now() - started_at), 0)::bigint AS elapsed
           FROM auto_rollback_watches",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        let (secs, percent): (i32, i16) = (r.try_get("watch_secs")?, r.try_get("fail_percent")?);
        let decode = |e| sqlx::Error::Decode(Box::new(e));
        Ok(Watched {
            app: r.try_get("app_id")?,
            deployment: r.try_get("deployment_id")?,
            container: r.try_get("container")?,
            digest: r.try_get("digest")?,
            watch: Watch {
                enabled: true,
                watch_secs: u32::try_from(secs).map_err(decode)?,
                fail_percent: u8::try_from(percent).map_err(decode)?,
            },
            elapsed_secs: u64::try_from(r.try_get::<i64, _>("elapsed")?).map_err(decode)?,
        })
    })
    .collect()
}
