//! Docker cleanup in Postgres: the schedule per server, the run log, and the set of
//! images that must be kept (the pinned digest and the digests an app can roll back to).

use std::collections::HashSet;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::cleanup::{Every, Keep};

/// How many of an app's newest distinct successful digests are kept: as many as a
/// rollback request accepts.
pub const ROLLBACK_KEEP: i64 = crate::apps::ROLLBACK_LOOKUP;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub every: Every,
    pub at_hour: u8,
    /// Unix seconds.
    pub next_run_at: i64,
}

pub async fn get_settings(pool: &PgPool, server: Uuid) -> Result<Option<Settings>, sqlx::Error> {
    sqlx::query(
        "SELECT schedule, at_hour, EXTRACT(EPOCH FROM next_run_at)::BIGINT AS next_at
           FROM cleanup_settings WHERE server_id = $1",
    )
    .bind(server)
    .fetch_optional(pool)
    .await?
    .map(|r| {
        let every: String = r.try_get("schedule")?;
        let hour: i16 = r.try_get("at_hour")?;
        Ok(Settings {
            every: Every::parse(&every).ok_or_else(|| sqlx::Error::Decode("schedule".into()))?,
            at_hour: u8::try_from(hour).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
            next_run_at: r.try_get("next_at")?,
        })
    })
    .transpose()
}

/// Sets the schedule, or switches it off with `None`. False when the hour is out of range.
pub async fn set_settings(
    pool: &PgPool,
    server: Uuid,
    s: Option<(Every, u8)>,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let Some((every, hour)) = s else {
        sqlx::query("DELETE FROM cleanup_settings WHERE server_id = $1")
            .bind(server)
            .execute(pool)
            .await?;
        return Ok(true);
    };
    let Some(next) = every.next_after(hour, now).filter(|_| hour <= 23) else {
        return Ok(false);
    };
    sqlx::query(
        "INSERT INTO cleanup_settings (server_id, schedule, at_hour, next_run_at)
         VALUES ($1, $2, $3, to_timestamp($4::double precision))
         ON CONFLICT (server_id) DO UPDATE
            SET schedule = $2, at_hour = $3, next_run_at = to_timestamp($4::double precision),
                updated_at = now()",
    )
    .bind(server)
    .bind(every.as_str())
    .bind(i16::from(hour))
    .bind(next as f64)
    .execute(pool)
    .await?;
    Ok(true)
}

/// Servers whose scheduled cleanup is due. Each one is moved to its next slot in the same
/// transaction, so a slot is handed out once.
pub async fn take_due(pool: &PgPool, now: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let due = sqlx::query(
        "SELECT server_id, schedule, at_hour FROM cleanup_settings
          WHERE next_run_at <= to_timestamp($1::double precision)
          FOR UPDATE SKIP LOCKED",
    )
    .bind(now as f64)
    .fetch_all(&mut *tx)
    .await?;
    let mut out = Vec::new();
    for r in &due {
        let id: Uuid = r.try_get("server_id")?;
        let every: String = r.try_get("schedule")?;
        let hour: i16 = r.try_get("at_hour")?;
        let next = Every::parse(&every)
            .zip(u8::try_from(hour).ok())
            .and_then(|(e, h)| e.next_after(h, now));
        let Some(next) = next else {
            tracing::error!("cleanup schedule of server {id} is invalid and is switched off");
            sqlx::query("DELETE FROM cleanup_settings WHERE server_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            continue;
        };
        sqlx::query(
            "UPDATE cleanup_settings SET next_run_at = to_timestamp($2::double precision)
              WHERE server_id = $1",
        )
        .bind(id)
        .bind(next as f64)
        .execute(&mut *tx)
        .await?;
        out.push(id);
    }
    tx.commit().await?;
    Ok(out)
}

/// Starts a run record. `None` when this server already has a cleanup running.
pub async fn begin_run(
    pool: &PgPool,
    server: Uuid,
    trigger: &str,
    by: Option<Uuid>,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO cleanup_runs (server_id, trigger, requested_by, status)
         VALUES ($1, $2, $3, 'running') ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(server)
    .bind(trigger)
    .bind(by)
    .fetch_optional(pool)
    .await
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub freed_bytes: u64,
    pub images_removed: u32,
    pub containers_removed: u32,
    pub cache_pruned: bool,
}

/// Closes a run with what it did. With an error code the run is `failed`, and the numbers
/// still say how far it got.
pub async fn finish_run(
    pool: &PgPool,
    id: i64,
    o: &Outcome,
    error_code: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE cleanup_runs SET status = $2, finished_at = now(), freed_bytes = $3,
                images_removed = $4, containers_removed = $5, cache_pruned = $6, error_code = $7
          WHERE id = $1 AND status = 'running'",
    )
    .bind(id)
    .bind(if error_code.is_some() {
        "failed"
    } else {
        "succeeded"
    })
    .bind(i64::try_from(o.freed_bytes).unwrap_or(i64::MAX))
    .bind(i32::try_from(o.images_removed).unwrap_or(i32::MAX))
    .bind(i32::try_from(o.containers_removed).unwrap_or(i32::MAX))
    .bind(o.cache_pruned)
    .bind(error_code)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// After a stop, runs that were running will never finish.
pub async fn fail_interrupted(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE cleanup_runs SET status = 'failed', finished_at = now(), error_code = 'interrupted'
          WHERE status = 'running'",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRow {
    pub status: String,
    pub trigger: String,
    pub freed_bytes: Option<i64>,
    pub images_removed: Option<i32>,
    pub containers_removed: Option<i32>,
    pub error_code: Option<String>,
    pub started_at: i64,
}

pub async fn list_runs(
    pool: &PgPool,
    server: Uuid,
    limit: i64,
) -> Result<Vec<RunRow>, sqlx::Error> {
    sqlx::query(
        "SELECT status, trigger, freed_bytes, images_removed, containers_removed, error_code,
                EXTRACT(EPOCH FROM started_at)::BIGINT AS started
           FROM cleanup_runs WHERE server_id = $1 ORDER BY started_at DESC LIMIT $2",
    )
    .bind(server)
    .bind(limit)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok(RunRow {
            status: r.try_get("status")?,
            trigger: r.try_get("trigger")?,
            freed_bytes: r.try_get("freed_bytes")?,
            images_removed: r.try_get("images_removed")?,
            containers_removed: r.try_get("containers_removed")?,
            error_code: r.try_get("error_code")?,
            started_at: r.try_get("started")?,
        })
    })
    .collect()
}

/// What a cleanup on this server must never remove: the repositories of its apps, every
/// app's pinned digest, and the newest `ROLLBACK_KEEP` successfully deployed digests of
/// each app (the ones a rollback can still pick).
pub async fn keep_set(pool: &PgPool, server: Uuid) -> Result<Keep, sqlx::Error> {
    let mut keep = Keep::default();
    // One snapshot for both reads, so a deploy between them cannot drop a protected digest.
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    for r in sqlx::query(
        "SELECT image_repo, pinned_digest, current_container FROM apps WHERE server_id = $1",
    )
    .bind(server)
    .fetch_all(&mut *tx)
    .await?
    {
        let repo: String = r.try_get("image_repo")?;
        let digest: String = r.try_get("pinned_digest")?;
        let current: Option<String> = r.try_get("current_container")?;
        keep.current_containers.extend(current);
        keep.app_repos.insert(repo.clone());
        keep.rollback.insert((repo, digest));
    }
    let rolled: Vec<(String, String)> = sqlx::query_as(
        "SELECT image_repo, digest FROM (
             SELECT a.image_repo, d.digest,
                    row_number() OVER (PARTITION BY d.app_id
                                       ORDER BY max(d.finished_at) DESC) AS rn
               FROM deployments d JOIN apps a ON a.id = d.app_id
              WHERE a.server_id = $1 AND d.status = 'succeeded'
                AND d.digest <> a.pinned_digest
              GROUP BY a.image_repo, d.app_id, d.digest
         ) t WHERE rn <= $2",
    )
    .bind(server)
    .bind(ROLLBACK_KEEP)
    .fetch_all(&mut *tx)
    .await?;
    keep.rollback
        .extend(rolled.into_iter().collect::<HashSet<_>>());
    tx.commit().await?;
    Ok(keep)
}
