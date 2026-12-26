//! Scheduled jobs of an app and their runs, in Postgres. A job never has two runs at once:
//! the unique index `app_job_runs_one_active_per_job` allows one `due` or `running` run per
//! job, and every insert here is `ON CONFLICT DO NOTHING`, so a schedule tick that finds the
//! previous run still going skips that slot instead of piling up. A queued run is claimed
//! with `UPDATE ... SKIP LOCKED`, the same way backups are.

use std::time::Duration;

use sqlx::{PgPool, Row};
use tokio::time::Instant;
use uuid::Uuid;

use crate::jobs::{JobSpec, RUNS_KEEP, keep_output, next_after};

/// Jobs one app may have.
pub const JOBS_PER_APP: i64 = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRow {
    pub id: Uuid,
    pub app_id: Uuid,
    pub name: String,
    pub cron: String,
    pub timezone: String,
    pub command: String,
    pub enabled: bool,
    /// Unix seconds.
    pub next_run_at: i64,
}

fn job_of(r: &sqlx::postgres::PgRow) -> Result<JobRow, sqlx::Error> {
    Ok(JobRow {
        id: r.try_get("id")?,
        app_id: r.try_get("app_id")?,
        name: r.try_get("name")?,
        cron: r.try_get("cron")?,
        timezone: r.try_get("timezone")?,
        command: r.try_get("command")?,
        enabled: r.try_get("enabled")?,
        next_run_at: r.try_get("next_at")?,
    })
}

const JOB_COLS: &str = "id, app_id, name, cron, timezone, command, enabled,
    EXTRACT(EPOCH FROM next_run_at)::BIGINT AS next_at";

pub async fn list_jobs(pool: &PgPool, app: Uuid) -> Result<Vec<JobRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {JOB_COLS} FROM app_jobs WHERE app_id = $1 ORDER BY name"
    )))
    .bind(app)
    .fetch_all(pool)
    .await?
    .iter()
    .map(job_of)
    .collect()
}

pub async fn get_job(pool: &PgPool, id: Uuid) -> Result<Option<JobRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {JOB_COLS} FROM app_jobs WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(job_of)
    .transpose()
}

#[derive(Debug, PartialEq, Eq)]
pub enum AddOutcome {
    Added(Uuid),
    /// The app already has a job with this name.
    Duplicate,
    TooMany,
    /// The app does not exist.
    NoApp,
}

/// Counts and inserts under a lock on the app row, so two requests at 19 jobs cannot both
/// add one.
pub async fn add_job(pool: &PgPool, app: Uuid, s: &JobSpec) -> Result<AddOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let locked: Option<Uuid> = sqlx::query_scalar("SELECT id FROM apps WHERE id = $1 FOR UPDATE")
        .bind(app)
        .fetch_optional(&mut *tx)
        .await?;
    if locked.is_none() {
        return Ok(AddOutcome::NoApp);
    }
    let have: i64 = sqlx::query_scalar("SELECT count(*) FROM app_jobs WHERE app_id = $1")
        .bind(app)
        .fetch_one(&mut *tx)
        .await?;
    if have >= JOBS_PER_APP {
        return Ok(AddOutcome::TooMany);
    }
    let id = Uuid::new_v4();
    let r = sqlx::query(
        "INSERT INTO app_jobs (id, app_id, name, cron, timezone, command, next_run_at)
         VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7::double precision))
         ON CONFLICT (app_id, name) DO NOTHING",
    )
    .bind(id)
    .bind(app)
    .bind(&s.name)
    .bind(&s.cron)
    .bind(&s.timezone)
    .bind(&s.command)
    .bind(s.first_run as f64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(if r.rows_affected() == 1 {
        AddOutcome::Added(id)
    } else {
        AddOutcome::Duplicate
    })
}

/// False when the job is not this app's.
pub async fn delete_job(pool: &PgPool, app: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("DELETE FROM app_jobs WHERE id = $1 AND app_id = $2")
            .bind(id)
            .bind(app)
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}

/// Switches a job on or off. Switching on plans the next run from `now`, so an old
/// `next_run_at` never fires a burst. False when the job is not this app's or its stored
/// schedule no longer parses.
pub async fn set_enabled(
    pool: &PgPool,
    app: Uuid,
    id: Uuid,
    on: bool,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let Some(job) = get_job(pool, id).await?.filter(|j| j.app_id == app) else {
        return Ok(false);
    };
    let Some(next) = next_after(&job.cron, &job.timezone, now) else {
        return Ok(false);
    };
    let mut tx = pool.begin().await?;
    let changed = sqlx::query(
        "UPDATE app_jobs SET enabled = $2, next_run_at = to_timestamp($3::double precision)
          WHERE id = $1",
    )
    .bind(id)
    .bind(on)
    .bind(next as f64)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if changed && !on {
        // A scheduled run still waiting for a slot must not start after the job is off.
        // "Run now" runs are the person's explicit choice and stay.
        sqlx::query(
            "UPDATE app_job_runs SET status = 'failed', finished_at = now(), error_code = 'cancelled'
              WHERE job_id = $1 AND status = 'due' AND trigger = 'schedule'",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(changed)
}

/// Switches a job off after a run that timed out, and cancels its scheduled runs still
/// waiting, like `set_enabled(false)`. The timed-out run itself is left to `finish_run`.
pub async fn disable_job(pool: &PgPool, id: Uuid) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE app_jobs SET enabled = false WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE app_job_runs SET status = 'failed', finished_at = now(), error_code = 'cancelled'
          WHERE job_id = $1 AND status = 'due' AND trigger = 'schedule'",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

async fn insert_run(
    tx: &mut sqlx::PgConnection,
    job: Uuid,
    trigger: &str,
    by: Option<Uuid>,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "INSERT INTO app_job_runs (id, job_id, status, trigger, requested_by)
         VALUES ($1, $2, 'due', $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(job)
    .bind(trigger)
    .bind(by)
    .execute(tx)
    .await?
    .rows_affected()
        == 1)
}

/// Queues a run for every enabled job whose time has come and moves the job to its next
/// slot. A job whose previous run is still waiting or running is skipped for this slot.
/// A job whose stored schedule no longer parses is switched off. Returns the runs queued.
pub async fn enqueue_due(pool: &PgPool, now: i64) -> Result<usize, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let due = sqlx::query(
        "SELECT id, cron, timezone FROM app_jobs
          WHERE enabled AND next_run_at <= to_timestamp($1::double precision)
          FOR UPDATE SKIP LOCKED",
    )
    .bind(now as f64)
    .fetch_all(&mut *tx)
    .await?;
    let mut queued = 0;
    for r in &due {
        let id: Uuid = r.try_get("id")?;
        let cron: String = r.try_get("cron")?;
        let zone: String = r.try_get("timezone")?;
        let Some(next) = next_after(&cron, &zone, now) else {
            tracing::error!("job {id} has an invalid schedule and is switched off");
            sqlx::query("UPDATE app_jobs SET enabled = false WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            continue;
        };
        sqlx::query(
            "UPDATE app_jobs SET next_run_at = to_timestamp($2::double precision) WHERE id = $1",
        )
        .bind(id)
        .bind(next as f64)
        .execute(&mut *tx)
        .await?;
        if insert_run(&mut tx, id, "schedule", None).await? {
            queued += 1;
        } else {
            tracing::warn!("job {id} is still running: this slot is skipped");
        }
    }
    tx.commit().await?;
    Ok(queued)
}

/// "Run now". False when the job is not this app's or already has a run waiting or running.
pub async fn enqueue_now(
    pool: &PgPool,
    app: Uuid,
    job: Uuid,
    by: Uuid,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let exists: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM app_jobs WHERE id = $1 AND app_id = $2")
            .bind(job)
            .bind(app)
            .fetch_optional(&mut *tx)
            .await?;
    let queued = match exists {
        Some(id) => insert_run(&mut tx, id, "manual", Some(by)).await?,
        None => false,
    };
    tx.commit().await?;
    Ok(queued)
}

/// What a worker needs to run one claimed run.
#[derive(Debug, Clone)]
pub struct Claimed {
    pub run_id: Uuid,
    pub job_id: Uuid,
    pub job_name: String,
    pub command: String,
    pub app_id: Uuid,
    pub app_name: String,
    pub server_id: Uuid,
    pub container: Option<String>,
}

fn claimed_of(r: &sqlx::postgres::PgRow) -> Result<Claimed, sqlx::Error> {
    Ok(Claimed {
        run_id: r.try_get("run_id")?,
        job_id: r.try_get("job_id")?,
        job_name: r.try_get("job_name")?,
        command: r.try_get("command")?,
        app_id: r.try_get("app_id")?,
        app_name: r.try_get("app_name")?,
        server_id: r.try_get("server_id")?,
        container: r.try_get("current_container")?,
    })
}

pub async fn claim_next(pool: &PgPool) -> Result<Option<Claimed>, sqlx::Error> {
    sqlx::query(
        "WITH c AS (
             UPDATE app_job_runs SET status = 'running', started_at = now()
              WHERE id = (SELECT id FROM app_job_runs WHERE status = 'due'
                           ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
          RETURNING id, job_id)
         SELECT c.id AS run_id, j.id AS job_id, j.name AS job_name, j.command,
                a.id AS app_id, a.name AS app_name, a.server_id, a.current_container
           FROM c JOIN app_jobs j ON j.id = c.job_id JOIN apps a ON a.id = j.app_id",
    )
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(claimed_of)
    .transpose()
}

/// Records how a run ended and drops the runs beyond `RUNS_KEEP`. `exit` is `None` when
/// the command could not be started or the connection failed; `error_code` then says why.
/// The run succeeded only with exit code 0 and no error code. False if the run was not
/// running any more.
pub async fn finish_run(
    pool: &PgPool,
    run: Uuid,
    exit: Option<i32>,
    output: &str,
    error_code: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let ok = exit == Some(0) && error_code.is_none();
    let job: Option<Uuid> = sqlx::query_scalar(
        "UPDATE app_job_runs SET status = $2, finished_at = now(), exit_code = $3, output = $4,
                error_code = CASE WHEN $2 = 'succeeded' THEN NULL ELSE COALESCE(error_code, $5) END
          WHERE id = $1 AND status = 'running' RETURNING job_id",
    )
    .bind(run)
    .bind(if ok { "succeeded" } else { "failed" })
    .bind(exit)
    .bind(keep_output(output))
    .bind(error_code)
    .fetch_optional(pool)
    .await?;
    let Some(job) = job else { return Ok(false) };
    sqlx::query(
        "DELETE FROM app_job_runs
          WHERE job_id = $1 AND status IN ('succeeded', 'failed')
            AND id NOT IN (SELECT id FROM app_job_runs WHERE job_id = $1
                            ORDER BY created_at DESC LIMIT $2)",
    )
    .bind(job)
    .bind(RUNS_KEEP)
    .execute(pool)
    .await?;
    Ok(true)
}

/// The error code of a run whose container a deploy stopped.
pub const STOPPED_BY_DEPLOY: &str = "stopped_by_deploy";

/// Waits up to `limit` for the runs of `app` that are running now, then marks those still
/// going as stopped by the deploy. Runs started later are not waited for. Returns how many
/// were marked; their own end keeps the code.
pub async fn wait_before_stop(
    pool: &PgPool,
    app: Uuid,
    limit: Duration,
    every: Duration,
) -> Result<u64, sqlx::Error> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT r.id FROM app_job_runs r JOIN app_jobs j ON j.id = r.job_id
          WHERE j.app_id = $1 AND r.status = 'running'",
    )
    .bind(app)
    .fetch_all(pool)
    .await?;
    let deadline = Instant::now() + limit;
    while !ids.is_empty() {
        let left: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM app_job_runs WHERE id = ANY($1) AND status = 'running')",
        )
        .bind(&ids)
        .fetch_one(pool)
        .await?;
        if !left {
            break;
        }
        if Instant::now() >= deadline {
            return Ok(sqlx::query(
                "UPDATE app_job_runs SET error_code = $2
                  WHERE id = ANY($1) AND status = 'running'",
            )
            .bind(&ids)
            .bind(STOPPED_BY_DEPLOY)
            .execute(pool)
            .await?
            .rows_affected());
        }
        tokio::time::sleep(every).await;
    }
    Ok(0)
}

/// After a stop, runs that were running will never finish. Returns them, so the caller can
/// tell the alert rules about each one like any other failed run.
pub async fn fail_interrupted(pool: &PgPool) -> Result<Vec<Claimed>, sqlx::Error> {
    sqlx::query(
        "WITH u AS (
             UPDATE app_job_runs SET status = 'failed', finished_at = now(),
                    error_code = 'interrupted'
              WHERE status = 'running' RETURNING id, job_id)
         SELECT u.id AS run_id, j.id AS job_id, j.name AS job_name, j.command,
                a.id AS app_id, a.name AS app_name, a.server_id, a.current_container
           FROM u JOIN app_jobs j ON j.id = u.job_id JOIN apps a ON a.id = j.app_id",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(claimed_of)
    .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRow {
    pub id: Uuid,
    pub status: String,
    pub trigger: String,
    pub exit_code: Option<i32>,
    pub output: String,
    pub error_code: Option<String>,
    pub created_at: i64,
    pub finished_at: Option<i64>,
}

pub async fn list_runs(pool: &PgPool, job: Uuid, limit: i64) -> Result<Vec<RunRow>, sqlx::Error> {
    sqlx::query(
        "SELECT id, status, trigger, exit_code, output, error_code,
                EXTRACT(EPOCH FROM created_at)::BIGINT AS created,
                EXTRACT(EPOCH FROM finished_at)::BIGINT AS finished
           FROM app_job_runs WHERE job_id = $1 ORDER BY created_at DESC LIMIT $2",
    )
    .bind(job)
    .bind(limit)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok(RunRow {
            id: r.try_get("id")?,
            status: r.try_get("status")?,
            trigger: r.try_get("trigger")?,
            exit_code: r.try_get("exit_code")?,
            output: r.try_get("output")?,
            error_code: r.try_get("error_code")?,
            created_at: r.try_get("created")?,
            finished_at: r.try_get("finished")?,
        })
    })
    .collect()
}
