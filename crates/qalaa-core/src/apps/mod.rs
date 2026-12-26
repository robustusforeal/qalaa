//! Persistence for apps and deployments. All queries use placeholders. App env values
//! are stored only as ciphertext and are never returned to a caller.

#[cfg(feature = "db")]
pub mod adopt;
#[cfg(feature = "db")]
pub mod env;
#[cfg(feature = "db")]
pub mod import;
#[cfg(feature = "db")]
pub mod ops_store;

use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use crate::auth::AuthError;
use crate::auth::crypto::SecretBox;

#[derive(Debug, Clone)]
pub struct AppRecord {
    pub id: Uuid,
    pub name: String,
    pub server_id: Uuid,
    pub server_name: String,
    pub image_repo: String,
    pub pinned_digest: String,
    pub internal_port: u16,
    pub health_path: String,
    pub env_enc: Vec<u8>,
    pub current_container: Option<String>,
}

fn app_of(r: &PgRow) -> Result<AppRecord, sqlx::Error> {
    let port: i32 = r.try_get("internal_port")?;
    Ok(AppRecord {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        server_id: r.try_get("server_id")?,
        server_name: r.try_get("server_name")?,
        image_repo: r.try_get("image_repo")?,
        pinned_digest: r.try_get("pinned_digest")?,
        internal_port: u16::try_from(port).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        health_path: r.try_get("health_path")?,
        env_enc: r.try_get("env_enc")?,
        current_container: r.try_get("current_container")?,
    })
}

macro_rules! app_select {
    ($tail:literal) => {
        concat!(
            "SELECT a.id, a.name, a.server_id, s.name AS server_name, a.image_repo, ",
            "a.pinned_digest, a.internal_port, a.health_path, a.env_enc, a.current_container ",
            "FROM apps a JOIN servers s ON s.id = a.server_id ",
            $tail
        )
    };
}

// ---- env encryption --------------------------------------------------------

pub(crate) fn env_aad(app: Uuid) -> Vec<u8> {
    let mut aad = b"app-env:".to_vec();
    aad.extend_from_slice(app.as_bytes());
    aad
}

/// Encrypts the env pairs, binding the ciphertext to the app id.
pub fn seal_env(
    vault: &SecretBox,
    app: Uuid,
    env: &[(String, String)],
) -> Result<Vec<u8>, AuthError> {
    let json = serde_json::to_vec(env).map_err(|_| AuthError::Crypto)?;
    vault.seal(&json, &env_aad(app))
}

pub fn open_env(
    vault: &SecretBox,
    app: Uuid,
    sealed: &[u8],
) -> Result<Vec<(String, String)>, AuthError> {
    let json = vault.open(sealed, &env_aad(app))?;
    serde_json::from_slice(&json).map_err(|_| AuthError::Crypto)
}

// ---- apps ------------------------------------------------------------------

pub struct NewApp<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub server_id: Uuid,
    pub image_repo: &'a str,
    pub digest: &'a str,
    pub port: u16,
    pub health_path: &'a str,
    pub env_enc: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum CreateOutcome {
    Created,
    DuplicateName,
    NoServer,
}

/// Whether an app of this name exists. `create_app` still decides; this only spares work.
pub async fn name_taken(pool: &PgPool, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM apps WHERE name = $1)")
        .bind(name)
        .fetch_one(pool)
        .await
}

pub async fn create_app(pool: &PgPool, a: &NewApp<'_>) -> Result<CreateOutcome, sqlx::Error> {
    let r = sqlx::query(
        "INSERT INTO apps (id, name, server_id, image_repo, pinned_digest, internal_port, health_path, env_enc)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(a.id)
    .bind(a.name)
    .bind(a.server_id)
    .bind(a.image_repo)
    .bind(a.digest)
    .bind(i32::from(a.port))
    .bind(a.health_path)
    .bind(a.env_enc)
    .execute(pool)
    .await;
    match r {
        Ok(_) => Ok(CreateOutcome::Created),
        Err(e) => match e.as_database_error() {
            Some(d) if d.is_unique_violation() => Ok(CreateOutcome::DuplicateName),
            Some(d) if d.is_foreign_key_violation() => Ok(CreateOutcome::NoServer),
            _ => Err(e),
        },
    }
}

pub async fn list_apps(pool: &PgPool) -> Result<Vec<AppRecord>, sqlx::Error> {
    sqlx::query(app_select!("ORDER BY a.name"))
        .fetch_all(pool)
        .await?
        .iter()
        .map(app_of)
        .collect()
}

pub async fn get_app(pool: &PgPool, id: Uuid) -> Result<Option<AppRecord>, sqlx::Error> {
    sqlx::query(app_select!("WHERE a.id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(app_of)
        .transpose()
}

// ---- deployments -----------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeployStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
}

impl DeployStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DeployStatus::Pending => "pending",
            DeployStatus::Running => "running",
            DeployStatus::Succeeded => "succeeded",
            DeployStatus::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(DeployStatus::Pending),
            "running" => Some(DeployStatus::Running),
            "succeeded" => Some(DeployStatus::Succeeded),
            "failed" => Some(DeployStatus::Failed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeploymentRow {
    pub id: Uuid,
    pub digest: String,
    pub status: DeployStatus,
    pub error_code: Option<String>,
    pub error: Option<String>,
    pub logs: Option<String>,
    pub created_at: String,
    /// The earlier deployment whose digest this one re-ran, if it is a rollback.
    pub rollback_of: Option<Uuid>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Begin {
    /// A new deployment row exists in `pending`. The caller must run it.
    Started(Uuid),
    /// The same key and digest were submitted before: nothing new is started.
    Replay(Uuid),
    /// The key was used before for a different digest.
    KeyReuse,
    /// Another deploy of this app is pending or running.
    Busy,
}

/// Creates the deployment row, or tells the caller why it must not run. The unique
/// `(app_id, idempotency_key)` constraint makes a double submit a no-op, and the partial
/// unique index lets only one pending or running deployment exist per app.
pub async fn begin_deployment(
    pool: &PgPool,
    app: Uuid,
    digest: &str,
    key: &str,
    requested_by: Uuid,
) -> Result<Begin, sqlx::Error> {
    begin(pool, app, digest, key, requested_by, None, false).await
}

/// A deploy the recovery of this app runs itself: it is not held back by its own reservation.
pub async fn begin_recovery_deployment(
    pool: &PgPool,
    app: Uuid,
    digest: &str,
    key: &str,
    requested_by: Uuid,
) -> Result<Begin, sqlx::Error> {
    begin(pool, app, digest, key, requested_by, None, true).await
}

/// Same row, same per-app exclusion and same idempotency key as a deploy, marked as a
/// rollback to the digest that deployment `target` saved. The caller gets the digest from
/// `pick_rollback`, never from the request.
pub async fn begin_rollback(
    pool: &PgPool,
    app: Uuid,
    digest: &str,
    key: &str,
    requested_by: Uuid,
    target: Uuid,
) -> Result<Begin, sqlx::Error> {
    begin(pool, app, digest, key, requested_by, Some(target), false).await
}

async fn begin(
    pool: &PgPool,
    app: Uuid,
    digest: &str,
    key: &str,
    requested_by: Uuid,
    rollback_of: Option<Uuid>,
    for_recovery: bool,
) -> Result<Begin, sqlx::Error> {
    if !for_recovery && crate::recovery::store::app_reserved(pool, app).await? {
        return Ok(Begin::Busy);
    }
    // Every deploy, rollback and recovery deploy is admitted here. The app row lock makes
    // this and a hand restart (`begin_restart`) take turns: a live restart lease refuses.
    let mut tx = pool.begin().await?;
    let leased: Option<bool> = sqlx::query_scalar(
        "SELECT COALESCE(restart_until > now(), false) FROM apps WHERE id = $1 FOR UPDATE",
    )
    .bind(app)
    .fetch_optional(&mut *tx)
    .await?;
    if leased == Some(true) || restoring(&mut tx, app).await? {
        return Ok(Begin::Busy);
    }
    // A recovery replaces the server's containers, so a rollout on them is over.
    if for_recovery {
        sqlx::query(
            "UPDATE deployments SET status = 'failed', error_code = 'rollout_aborted',
                    finished_at = now()
             WHERE id IN (SELECT deployment_id FROM rollouts WHERE app_id = $1)",
        )
        .bind(app)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM rollouts WHERE app_id = $1")
            .bind(app)
            .execute(&mut *tx)
            .await?;
    }
    let id = Uuid::new_v4();
    let inserted = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO deployments (id, app_id, digest, status, idempotency_key, requested_by, rollback_of)
         VALUES ($1, $2, $3, 'pending', $4, $5, $6)
         ON CONFLICT (app_id, idempotency_key) DO NOTHING RETURNING id",
    )
    .bind(id)
    .bind(app)
    .bind(digest)
    .bind(key)
    .bind(requested_by)
    .bind(rollback_of)
    .fetch_optional(&mut *tx)
    .await;
    match inserted {
        Ok(Some(id)) => {
            tx.commit().await?;
            Ok(Begin::Started(id))
        }
        Ok(None) => {
            drop(tx);
            let (prev, prev_digest): (Uuid, String) = sqlx::query_as(
                "SELECT id, digest FROM deployments WHERE app_id = $1 AND idempotency_key = $2",
            )
            .bind(app)
            .bind(key)
            .fetch_one(pool)
            .await?;
            Ok(if prev_digest == digest {
                Begin::Replay(prev)
            } else {
                Begin::KeyReuse
            })
        }
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_unique_violation()) =>
        {
            Ok(Begin::Busy)
        }
        Err(e) => Err(e),
    }
}

/// A restore writes into the app's data: no container of it may be started meanwhile.
/// Read under the app row lock, which `backups::start_restore` takes too.
async fn restoring(db: &mut sqlx::PgConnection, app: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM restores r JOIN backup_targets t ON t.id = r.target_id
                         WHERE t.app_id = $1 AND r.status = 'running')",
    )
    .bind(app)
    .fetch_one(db)
    .await
}

#[derive(Debug, PartialEq, Eq)]
pub enum RestartAdmit {
    /// The app is leased to this restart until `end_restart` or the lease runs out.
    Admitted,
    /// A deploy, rollback or recovery holds the app, or another restart does.
    Busy,
    NoApp,
}

/// Admits a hand restart. In one transaction under the app row lock: refused while a
/// deploy, rollback or recovery is pending or running, or while another restart's lease is
/// live. Otherwise the app is leased for `lease_secs`, which only has to outlast the restart.
pub async fn begin_restart(
    pool: &PgPool,
    app: Uuid,
    lease_secs: u32,
) -> Result<RestartAdmit, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let leased: Option<bool> = sqlx::query_scalar(
        "SELECT COALESCE(restart_until > now(), false) FROM apps WHERE id = $1 FOR UPDATE",
    )
    .bind(app)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(leased) = leased else {
        return Ok(RestartAdmit::NoApp);
    };
    let deploying: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM deployments
                         WHERE app_id = $1 AND status IN ('pending', 'running'))",
    )
    .bind(app)
    .fetch_one(&mut *tx)
    .await?;
    // On this transaction, so no second pool connection is taken while it is open.
    if leased
        || deploying
        || restoring(&mut tx, app).await?
        || crate::recovery::store::app_reserved(&mut *tx, app).await?
    {
        return Ok(RestartAdmit::Busy);
    }
    sqlx::query("UPDATE apps SET restart_until = now() + $2::double precision * interval '1 second' WHERE id = $1")
        .bind(app)
        .bind(f64::from(lease_secs))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(RestartAdmit::Admitted)
}

/// Ends the lease of `begin_restart`, on success and on failure alike.
pub async fn end_restart(pool: &PgPool, app: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE apps SET restart_until = NULL WHERE id = $1")
        .bind(app)
        .execute(pool)
        .await?;
    Ok(())
}

/// Whether a deployment of the app already exists under this idempotency key. A retry of a
/// request that started a deploy must reach `begin_*`, which replays it, and not any rule
/// that would ask again.
pub async fn key_used(pool: &PgPool, app: Uuid, key: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM deployments WHERE app_id = $1 AND idempotency_key = $2)",
    )
    .bind(app)
    .bind(key)
    .fetch_one(pool)
    .await
}

/// `pending` to `running`. False if the row was not pending.
pub async fn mark_running(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    let n = sqlx::query(
        "UPDATE deployments SET status = 'running', started_at = now()
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(id)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Keeps log lines on a finished deployment: what its container said before an automatic
/// rollback removed it. The text is redacted by the caller.
pub async fn save_deployment_logs(pool: &PgPool, id: Uuid, logs: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET logs = $2 WHERE id = $1")
        .bind(id)
        .bind(logs)
        .execute(pool)
        .await?;
    Ok(())
}

pub struct Finish<'a> {
    pub id: Uuid,
    pub app: Uuid,
    pub digest: &'a str,
    pub container: &'a str,
    pub error_code: Option<&'a str>,
    pub error: Option<&'a str>,
    pub logs: Option<&'a str>,
}

/// Ends a deployment. On success the app's pinned digest and current container move in
/// the same transaction, so they never disagree with the deployment history.
pub async fn finish_deployment(
    pool: &PgPool,
    f: &Finish<'_>,
    succeeded: bool,
) -> Result<bool, sqlx::Error> {
    finish(pool, f, succeeded, true).await
}

/// Same as `finish_deployment`, but the app's current container stays unset: a recovery
/// publishes the container itself, after the data is back.
pub async fn finish_deployment_held(
    pool: &PgPool,
    f: &Finish<'_>,
    succeeded: bool,
) -> Result<bool, sqlx::Error> {
    finish(pool, f, succeeded, false).await
}

async fn finish(
    pool: &PgPool,
    f: &Finish<'_>,
    succeeded: bool,
    publish: bool,
) -> Result<bool, sqlx::Error> {
    let status = if succeeded { "succeeded" } else { "failed" };
    let mut tx = pool.begin().await?;
    // The app row first, as `begin` and `begin_restart` take it: one lock order, no deadlock.
    sqlx::query("SELECT 1 FROM apps WHERE id = $1 FOR UPDATE")
        .bind(f.app)
        .fetch_optional(&mut *tx)
        .await?;
    let n = sqlx::query(
        "UPDATE deployments SET status = $2, container = $3, error_code = $4, error = $5,
                logs = $6, finished_at = now()
         WHERE id = $1 AND status IN ('pending', 'running')",
    )
    .bind(f.id)
    .bind(status)
    .bind(f.container)
    .bind(f.error_code)
    .bind(f.error)
    .bind(f.logs)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n != 1 {
        return Ok(false);
    }
    if succeeded {
        sqlx::query(
            "UPDATE apps SET pinned_digest = $2,
                    current_container = CASE WHEN $4 THEN $3 ELSE current_container END
              WHERE id = $1",
        )
        .bind(f.app)
        .bind(f.digest)
        .bind(f.container)
        .bind(publish)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Marks deployments left pending or running by a stopped panel as failed, so they do
/// not block the app for ever. Called once at startup. Qalaa runs as a single instance.
pub async fn fail_interrupted(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE deployments SET status = 'failed', error_code = 'interrupted',
                error = 'the panel stopped during this deploy', finished_at = now(),
                reconcile = status = 'running'
         WHERE status IN ('pending', 'running')
           AND id NOT IN (SELECT deployment_id FROM rollouts)",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

fn deployment_of(r: &PgRow) -> Result<DeploymentRow, sqlx::Error> {
    let status: String = r.try_get("status")?;
    Ok(DeploymentRow {
        id: r.try_get("id")?,
        digest: r.try_get("digest")?,
        status: DeployStatus::parse(&status)
            .ok_or_else(|| sqlx::Error::Decode("unknown deploy status".into()))?,
        error_code: r.try_get("error_code")?,
        error: r.try_get("error")?,
        logs: r.try_get("logs")?,
        created_at: r.try_get("created")?,
        rollback_of: r.try_get("rollback_of")?,
    })
}

pub async fn list_deployments(
    pool: &PgPool,
    app: Uuid,
    limit: i64,
) -> Result<Vec<DeploymentRow>, sqlx::Error> {
    sqlx::query(
        "SELECT id, digest, status, error_code, error, logs, rollback_of,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created
         FROM deployments WHERE app_id = $1 ORDER BY created_at DESC LIMIT $2",
    )
    .bind(app)
    .bind(limit)
    .fetch_all(pool)
    .await?
    .iter()
    .map(deployment_of)
    .collect()
}

/// One deployment of this app, however old. None when the id is another app's.
pub async fn get_deployment(
    pool: &PgPool,
    app: Uuid,
    id: Uuid,
) -> Result<Option<DeploymentRow>, sqlx::Error> {
    sqlx::query(
        "SELECT id, digest, status, error_code, error, logs, rollback_of,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created
         FROM deployments WHERE app_id = $1 AND id = $2",
    )
    .bind(app)
    .bind(id)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(deployment_of)
    .transpose()
}

/// Earlier successful deployments to roll back to: the latest success of each digest
/// the app is not running now, newest first.
/// How many distinct earlier digests a rollback request may name. Cleanup keeps this many
/// images per app, so a rollback never needs one that cleanup removed.
pub const ROLLBACK_LOOKUP: i64 = 50;

pub async fn list_rollback_targets(
    pool: &PgPool,
    app: Uuid,
    limit: i64,
) -> Result<Vec<DeploymentRow>, sqlx::Error> {
    sqlx::query(
        "SELECT * FROM (
             SELECT DISTINCT ON (d.digest) d.id, d.digest, d.status, d.error_code, d.error,
                    d.logs, d.rollback_of, d.finished_at,
                    to_char(d.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created
             FROM deployments d JOIN apps a ON a.id = d.app_id
             WHERE d.app_id = $1 AND d.status = 'succeeded' AND d.digest <> a.pinned_digest
             ORDER BY d.digest, d.finished_at DESC
         ) t ORDER BY t.finished_at DESC LIMIT $2",
    )
    .bind(app)
    .bind(limit)
    .fetch_all(pool)
    .await?
    .iter()
    .map(deployment_of)
    .collect()
}

/// The row a rollback request names, only if it is a successful deployment of a digest
/// other than the one running now. Anything else is refused, so a rollback can never
/// deploy a digest that did not pass a deploy before.
pub fn pick_rollback<'a>(
    candidates: &'a [DeploymentRow],
    target: Uuid,
    current_digest: &str,
) -> Option<&'a DeploymentRow> {
    candidates.iter().find(|d| {
        d.id == target && d.status == DeployStatus::Succeeded && d.digest != current_digest
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> SecretBox {
        static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
        SecretBox::from_key_bytes(
            KEY.get_or_init(|| crate::auth::token::random_bytes::<32>().unwrap()),
        )
        .unwrap()
    }

    fn row(status: DeployStatus, digest: &str) -> DeploymentRow {
        DeploymentRow {
            id: Uuid::new_v4(),
            digest: digest.to_owned(),
            status,
            error_code: None,
            error: None,
            logs: None,
            created_at: String::new(),
            rollback_of: None,
        }
    }

    #[test]
    fn rollback_picks_only_a_saved_successful_digest_that_is_not_running() {
        let old = row(DeployStatus::Succeeded, "sha256:old");
        let failed = row(DeployStatus::Failed, "sha256:bad");
        let running_now = row(DeployStatus::Succeeded, "sha256:now");
        let all = [old.clone(), failed.clone(), running_now.clone()];
        let picked = pick_rollback(&all, old.id, "sha256:now").unwrap();
        assert_eq!(picked.digest, "sha256:old");
        assert!(pick_rollback(&all, failed.id, "sha256:now").is_none());
        assert!(pick_rollback(&all, running_now.id, "sha256:now").is_none());
        assert!(pick_rollback(&all, Uuid::new_v4(), "sha256:now").is_none());
    }

    #[test]
    fn env_roundtrips_hides_values_and_is_bound_to_the_app() {
        let app = Uuid::new_v4();
        let env = vec![("DB_PASSWORD".to_owned(), "correct-horse-battery".to_owned())];
        let sealed = seal_env(&vault(), app, &env).unwrap();
        assert!(
            !sealed
                .windows(7)
                .any(|w| w == b"correct" || w == b"DB_PASS")
        );
        assert_eq!(open_env(&vault(), app, &sealed).unwrap(), env);
        assert!(open_env(&vault(), Uuid::new_v4(), &sealed).is_err());
    }
}
