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
