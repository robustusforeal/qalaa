//! Retention of deploy, build and cleanup history (set on the panel update page). Rows that
//! rollback, the running version, an open approval or a job in progress need are never removed.

use sqlx::PgPool;

use crate::apps::ROLLBACK_LOOKUP;

pub const MIN_RETENTION_DAYS: u32 = 30;
pub const MAX_RETENTION_DAYS: u32 = 3650;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub deployments: u64,
    pub builds: u64,
    pub cleanup_runs: u64,
    pub logs: u64,
}

/// Deployments older than `$1` days that nothing needs. `$2` is how many distinct digests of
/// an app stay reachable: the rollback list and the running one.
const OLD_DEPLOYMENTS: &str = "
DELETE FROM deployments WHERE created_at < now() - make_interval(days => $1)
   AND status IN ('succeeded', 'failed') AND NOT reconcile
   AND id NOT IN (
       -- the newest finished and the newest successful one of each app
       (SELECT DISTINCT ON (app_id) id FROM deployments
         WHERE status IN ('succeeded', 'failed') ORDER BY app_id, created_at DESC)
       UNION
       (SELECT DISTINCT ON (app_id) id FROM deployments
         WHERE status = 'succeeded' ORDER BY app_id, created_at DESC)
       UNION
       -- the latest success of the digests a rollback may name, and of the running one
       SELECT id FROM (
           SELECT t.id, a.pinned_digest = t.digest AS pinned,
                  row_number() OVER (PARTITION BY t.app_id ORDER BY t.finished_at DESC) AS rn
             FROM (SELECT DISTINCT ON (app_id, digest) id, app_id, digest, finished_at
                     FROM deployments WHERE status = 'succeeded'
                    ORDER BY app_id, digest, finished_at DESC) t
             JOIN apps a ON a.id = t.app_id
       ) k WHERE k.pinned OR k.rn <= $2
       UNION SELECT deployment_id FROM rollouts
       UNION SELECT deployment_id FROM auto_rollback_watches
       UNION SELECT rollback_of FROM deployments WHERE rollback_of IS NOT NULL)";

/// Old builds, except the newest (and newest successful) of each app, the newest one of each
/// image that a kept deployment, the app or an open approval names, and anything waiting.
const OLD_BUILDS: &str = "
DELETE FROM builds WHERE created_at < now() - make_interval(days => $1)
   AND status IN ('succeeded', 'failed') AND deploy_result IS DISTINCT FROM 'waiting'
   AND id NOT IN (
       (SELECT DISTINCT ON (app_id) id FROM builds ORDER BY app_id, created_at DESC)
       UNION
       (SELECT DISTINCT ON (app_id) id FROM builds
         WHERE status = 'succeeded' ORDER BY app_id, created_at DESC)
       UNION
       (SELECT DISTINCT ON (b.app_id, b.image_digest) b.id FROM builds b
         WHERE EXISTS (SELECT 1 FROM deployments d
                        WHERE d.app_id = b.app_id AND d.digest = b.image_digest)
            OR EXISTS (SELECT 1 FROM apps a
                        WHERE a.id = b.app_id AND a.pinned_digest = b.image_digest)
            OR EXISTS (SELECT 1 FROM deploy_approvals p
                        WHERE p.app_id = b.app_id AND p.digest = b.image_digest
                          AND p.status = 'pending')
         ORDER BY b.app_id, b.image_digest, b.created_at DESC))";

const OLD_CLEANUP_RUNS: &str = "
DELETE FROM cleanup_runs WHERE started_at < now() - make_interval(days => $1)
   AND status <> 'running'
   AND id NOT IN (SELECT DISTINCT ON (server_id) id FROM cleanup_runs
                   ORDER BY server_id, started_at DESC)";

/// The logs of old rows that stayed, except the newest of each app.
const OLD_LOGS: [&str; 2] = [
    "UPDATE deployments SET logs = NULL
      WHERE logs IS NOT NULL AND created_at < now() - make_interval(days => $1)
        AND status IN ('succeeded', 'failed')
        AND id NOT IN (SELECT DISTINCT ON (app_id) id FROM deployments
                        ORDER BY app_id, created_at DESC)",
    "UPDATE builds SET logs = NULL
      WHERE logs IS NOT NULL AND created_at < now() - make_interval(days => $1)
        AND status IN ('succeeded', 'failed')
        AND id NOT IN (SELECT DISTINCT ON (app_id) id FROM builds
                        ORDER BY app_id, created_at DESC)",
];

/// The chosen number of days. `None` keeps everything.
pub async fn retention_days(pool: &PgPool) -> Result<Option<u32>, sqlx::Error> {
    let days: Option<i32> =
        sqlx::query_scalar("SELECT history_days FROM update_settings WHERE singleton")
            .fetch_one(pool)
            .await?;
    Ok(days.and_then(|d| u32::try_from(d).ok()))
}

pub async fn set_retention_days(pool: &PgPool, days: Option<u32>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE update_settings SET history_days = $1, updated_at = now() WHERE singleton")
        .bind(days.and_then(|d| i32::try_from(d).ok()))
        .execute(pool)
        .await?;
    Ok(())
}

/// Removes history older than `days`.
pub async fn prune(pool: &PgPool, days: u32) -> Result<Pruned, sqlx::Error> {
    let days = i32::try_from(days.max(MIN_RETENTION_DAYS)).unwrap_or(i32::MAX);
    let mut out = Pruned {
        deployments: sqlx::query(OLD_DEPLOYMENTS)
            .bind(days)
            .bind(ROLLBACK_LOOKUP + 1)
            .execute(pool)
            .await?
            .rows_affected(),
        ..Pruned::default()
    };
    // After the deployments, so the images they still name are known.
    out.builds = sqlx::query(OLD_BUILDS)
        .bind(days)
        .execute(pool)
        .await?
        .rows_affected();
    out.cleanup_runs = sqlx::query(OLD_CLEANUP_RUNS)
        .bind(days)
        .execute(pool)
        .await?
        .rows_affected();
    for sql in OLD_LOGS {
        out.logs += sqlx::query(sql)
            .bind(days)
            .execute(pool)
            .await?
            .rows_affected();
    }
    Ok(out)
}
