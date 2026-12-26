//! Recoveries in Postgres: the inputs of the plan, the run and its checklist, and the two
//! moves of an app record that a recovery makes. All queries use placeholders. Times cross
//! the database boundary as unix seconds.

use std::collections::HashMap;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::backup::spec::Kind;
use crate::recovery::{AppIn, Candidate, Seed, StepKind, TargetIn};

/// The apps on `server` with their backup targets and every backup that could be restored
/// (succeeded, and with the key, size and checksum a restore needs).
pub async fn plan_inputs(pool: &PgPool, server: Uuid) -> Result<Vec<AppIn>, sqlx::Error> {
    let apps = sqlx::query(
        "SELECT a.id, a.name, EXISTS (SELECT 1 FROM managed_databases m WHERE m.app_id = a.id) AS is_db
           FROM apps a WHERE a.server_id = $1
            AND NOT EXISTS (SELECT 1 FROM app_stacks k WHERE k.app_id = a.id) ORDER BY a.name",
    )
    .bind(server)
    .fetch_all(pool)
    .await?;
    let targets = sqlx::query(
        "SELECT t.id, t.app_id, t.kind, COALESCE(t.db_name, '') AS db_name,
                COALESCE(t.volume, '') AS volume
           FROM backup_targets t JOIN apps a ON a.id = t.app_id
          WHERE a.server_id = $1 ORDER BY t.name",
    )
    .bind(server)
    .fetch_all(pool)
    .await?;
    let backups = sqlx::query(
        "SELECT b.id, b.target_id, extract(epoch from b.finished_at)::bigint AS finished
           FROM backups b JOIN backup_targets t ON t.id = b.target_id
           JOIN apps a ON a.id = t.app_id
          WHERE a.server_id = $1 AND b.status = 'succeeded' AND b.finished_at IS NOT NULL
            AND b.object_key IS NOT NULL AND b.size_bytes IS NOT NULL AND b.sha256 IS NOT NULL",
    )
    .bind(server)
    .fetch_all(pool)
    .await?;

    let mut by_target: HashMap<Uuid, Vec<Candidate>> = HashMap::new();
    for r in &backups {
        by_target
            .entry(r.try_get("target_id")?)
            .or_default()
            .push(Candidate {
                backup: r.try_get("id")?,
                finished_at: r.try_get("finished")?,
            });
    }
    let mut by_app: HashMap<Uuid, Vec<TargetIn>> = HashMap::new();
    for r in &targets {
        let kind: String = r.try_get("kind")?;
        let kind =
            Kind::parse(&kind).ok_or_else(|| sqlx::Error::Decode("invalid stored kind".into()))?;
        let id: Uuid = r.try_get("id")?;
        let label: String = if kind == Kind::Volume {
            r.try_get("volume")?
        } else {
            r.try_get("db_name")?
        };
        by_app
            .entry(r.try_get("app_id")?)
            .or_default()
            .push(TargetIn {
                target: id,
                kind,
                label,
                candidates: by_target.remove(&id).unwrap_or_default(),
            });
    }
    let volumes: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT v.app_id, v.volume FROM app_volumes v JOIN apps a ON a.id = v.app_id
          WHERE a.server_id = $1
            AND NOT EXISTS (SELECT 1 FROM backup_targets t
                             WHERE t.app_id = v.app_id AND t.volume = v.volume)
          ORDER BY v.volume",
    )
    .bind(server)
    .fetch_all(pool)
    .await?;
    apps.iter()
        .map(|r| {
            let id: Uuid = r.try_get("id")?;
            Ok(AppIn {
                app: id,
                name: r.try_get("name")?,
                is_database: r.try_get("is_db")?,
                targets: by_app.remove(&id).unwrap_or_default(),
                volumes: volumes
                    .iter()
                    .filter(|(app, _)| *app == id)
                    .map(|(_, v)| v.clone())
                    .collect(),
            })
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct Recovery {
    pub id: Uuid,
    pub from_server_id: Uuid,
    pub from_server_name: String,
    pub to_server_id: Uuid,
    pub to_server_name: String,
    pub point: i64,
    pub status: String,
    /// `"recovery"` or `"move"`.
    pub kind: String,
    pub requested_by: Uuid,
    pub created_at: i64,
    pub finished_at: Option<i64>,
}

const RECOVERY_COLS: &str = "id, from_server_id, from_server_name, to_server_id, to_server_name, \
     extract(epoch from point)::bigint AS point, status, kind, requested_by, \
     extract(epoch from created_at)::bigint AS created, \
     extract(epoch from finished_at)::bigint AS finished";

fn recovery_of(r: &sqlx::postgres::PgRow) -> Result<Recovery, sqlx::Error> {
    Ok(Recovery {
        id: r.try_get("id")?,
        from_server_id: r.try_get("from_server_id")?,
        from_server_name: r.try_get("from_server_name")?,
        to_server_id: r.try_get("to_server_id")?,
        to_server_name: r.try_get("to_server_name")?,
        point: r.try_get("point")?,
        status: r.try_get("status")?,
        kind: r.try_get("kind")?,
        requested_by: r.try_get("requested_by")?,
        created_at: r.try_get("created")?,
        finished_at: r.try_get("finished")?,
    })
}

/// A server as a recovery records it.
pub struct ServerRef<'a> {
    pub id: Uuid,
    pub name: &'a str,
}

/// Creates the run and its whole checklist in one transaction. `None` when a recovery is
/// already running (the unique index decides, so two clicks make one recovery).
pub async fn start(
    pool: &PgPool,
    from: &ServerRef<'_>,
    to: &ServerRef<'_>,
    point: i64,
    by: Uuid,
    seeds: &[Seed],
) -> Result<Option<Uuid>, sqlx::Error> {
    start_kind(pool, from, to, point, by, seeds, "recovery").await
}

/// Same as `start`, for a run of the given kind (`"recovery"` or `"move"`).
pub async fn start_kind(
    pool: &PgPool,
    from: &ServerRef<'_>,
    to: &ServerRef<'_>,
    point: i64,
    by: Uuid,
    seeds: &[Seed],
    kind: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    let id = Uuid::new_v4();
    let mut tx = pool.begin().await?;
    let made = sqlx::query(
        "INSERT INTO recoveries (id, from_server_id, from_server_name, to_server_id,
                                 to_server_name, point, status, requested_by, kind)
         VALUES ($1, $2, $3, $4, $5, to_timestamp($6::double precision), 'running', $7, $8)
         ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(from.id)
    .bind(from.name)
    .bind(to.id)
    .bind(to.name)
    .bind(point as f64)
    .bind(by)
    .bind(kind)
    .execute(&mut *tx)
    .await?;
    if made.rows_affected() != 1 {
        tx.rollback().await?;
        return Ok(None);
    }
    for (ord, s) in seeds.iter().enumerate() {
        sqlx::query(
            "INSERT INTO recovery_steps (recovery_id, ord, app_id, app_name, kind, target_id,
                                         backup_id, label, status, error_code, finished_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                     CASE WHEN $10::text IS NULL THEN NULL ELSE now() END)",
        )
        .bind(id)
        .bind(i32::try_from(ord).unwrap_or(i32::MAX))
        .bind(s.app)
        .bind(&s.app_name)
        .bind(s.kind.as_str())
        .bind(s.target)
        .bind(s.backup)
        .bind(&s.label)
        .bind(if s.skip.is_some() {
            "skipped"
        } else {
            "pending"
        })
        .bind(s.skip)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(Some(id))
}

pub async fn get(pool: &PgPool, id: Uuid) -> Result<Option<Recovery>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {RECOVERY_COLS} FROM recoveries WHERE id = $1"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(recovery_of)
    .transpose()
}

/// The recoveries from one server, newest first.
pub async fn list_for_server(
    pool: &PgPool,
    server: Uuid,
    limit: i64,
) -> Result<Vec<Recovery>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {RECOVERY_COLS} FROM recoveries WHERE from_server_id = $1
          ORDER BY created_at DESC LIMIT $2"
    )))
    .bind(server)
    .bind(limit)
    .fetch_all(pool)
    .await?
    .iter()
    .map(recovery_of)
    .collect()
}

/// Recoveries a stopped panel left running: the worker takes them up again.
pub async fn running_ids(pool: &PgPool) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM recoveries WHERE status = 'running' ORDER BY created_at")
        .fetch_all(pool)
        .await
}

#[derive(Debug, Clone)]
pub struct Step {
    pub id: i64,
    pub app_id: Uuid,
    pub app_name: String,
    pub kind: StepKind,
    pub target_id: Option<Uuid>,
    pub backup_id: Option<Uuid>,
    pub label: String,
    pub status: String,
    pub error_code: Option<String>,
    pub note: Option<String>,
}

pub async fn steps(pool: &PgPool, recovery: Uuid) -> Result<Vec<Step>, sqlx::Error> {
    sqlx::query(
        "SELECT id, app_id, app_name, kind, target_id, backup_id, label, status, error_code, note
           FROM recovery_steps WHERE recovery_id = $1 ORDER BY ord",
    )
    .bind(recovery)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        let kind: String = r.try_get("kind")?;
        Ok(Step {
            id: r.try_get("id")?,
            app_id: r.try_get("app_id")?,
            app_name: r.try_get("app_name")?,
            kind: StepKind::parse(&kind)
                .ok_or_else(|| sqlx::Error::Decode("invalid stored step".into()))?,
            target_id: r.try_get("target_id")?,
            backup_id: r.try_get("backup_id")?,
            label: r.try_get("label")?,
            status: r.try_get("status")?,
            error_code: r.try_get("error_code")?,
            note: r.try_get("note")?,
        })
    })
    .collect()
}

/// Steps a stopped panel left running are failed: a half-finished deploy or restore is not
/// something to repeat blindly. The run goes on with the apps that did not start yet.
pub async fn fail_interrupted(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE recovery_steps SET status = 'failed', error_code = 'interrupted', finished_at = now()
          WHERE status = 'running'
            AND recovery_id IN (SELECT id FROM recoveries WHERE status = 'running')",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

/// `pending` to `running`. False if the step was not pending.
pub async fn begin_step(pool: &PgPool, step: i64) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE recovery_steps SET status = 'running' WHERE id = $1 AND status = 'pending'",
    )
    .bind(step)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// How a step ended.
pub enum Ended<'a> {
    Ok { note: Option<&'a str> },
    Skipped { code: &'a str },
    Failed { code: &'a str, detail: &'a str },
}

/// Records the end of a running step. False if it was not running any more.
pub async fn end_step(pool: &PgPool, step: i64, how: &Ended<'_>) -> Result<bool, sqlx::Error> {
    let (status, code, detail, note) = match how {
        Ended::Ok { note } => ("ok", None, None, *note),
        Ended::Skipped { code } => ("skipped", Some(*code), None, None),
        Ended::Failed { code, detail } => (
            "failed",
            Some(*code),
            Some(detail.chars().take(2000).collect::<String>()),
            None,
        ),
    };
    Ok(sqlx::query(
        "UPDATE recovery_steps SET status = $2, error_code = $3, error_detail = $4, note = $5,
                finished_at = now()
          WHERE id = $1 AND status = 'running'",
    )
    .bind(step)
    .bind(status)
    .bind(code)
    .bind(detail)
    .bind(note)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// The steps of an app that did not run because an earlier one failed.
pub async fn skip_pending(
    pool: &PgPool,
    recovery: Uuid,
    app: Uuid,
    code: &str,
) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE recovery_steps SET status = 'skipped', error_code = $3, finished_at = now()
          WHERE recovery_id = $1 AND app_id = $2 AND status = 'pending'",
    )
    .bind(recovery)
    .bind(app)
    .bind(code)
    .execute(pool)
    .await?
    .rows_affected())
}

/// Closes a running recovery. False if it was not running.
pub async fn finish(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE recoveries SET status = 'finished', finished_at = now()
          WHERE id = $1 AND status = 'running'",
    )
    .bind(id)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Moved {
    /// The app and its backup targets are on the new server now.
    Yes,
    /// It was already there (a recovery that was taken up again).
    AlreadyThere,
    /// The app is on a third server, or gone.
    No,
    /// A deployment of the app is running on the lost server: it must settle first.
    Busy,
}

/// Moves the app record, and its backup targets with it, from the lost server to the new
/// one in one transaction. The app has no container there yet, so nothing routes to it.
/// Scheduled backups of its targets are held back by `backup_hold_secs`, so none is taken of
/// data that is not restored yet.
pub async fn move_app(
    pool: &PgPool,
    app: Uuid,
    from: Uuid,
    to: Uuid,
    backup_hold_secs: i64,
) -> Result<Moved, sqlx::Error> {
    switch_server(pool, app, from, to, None, backup_hold_secs).await
}

/// The same move, for an app that already runs `container` on the new server (a live move):
/// the record and the container name change together. A failed route switch calls it again
/// the other way round, with the old server and the old container, to put the app back.
pub async fn switch_server(
    pool: &PgPool,
    app: Uuid,
    from: Uuid,
    to: Uuid,
    container: Option<&str>,
    backup_hold_secs: i64,
) -> Result<Moved, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // The row lock makes a deployment that starts now wait for this transaction (its insert
    // takes a share lock on the app), and one that started before is seen below.
    sqlx::query("SELECT 1 FROM apps WHERE id = $1 FOR UPDATE")
        .bind(app)
        .fetch_optional(&mut *tx)
        .await?;
    let deploying: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM deployments
                         WHERE app_id = $1 AND status IN ('pending', 'running'))",
    )
    .bind(app)
    .fetch_one(&mut *tx)
    .await?;
    if deploying {
        tx.rollback().await?;
        return Ok(Moved::Busy);
    }
    let moved = sqlx::query(
        "UPDATE apps SET server_id = $3, current_container = $4
          WHERE id = $1 AND server_id = $2",
    )
    .bind(app)
    .bind(from)
    .bind(to)
    .bind(container)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if moved == 0 {
        let now_on: Option<Uuid> = sqlx::query_scalar("SELECT server_id FROM apps WHERE id = $1")
            .bind(app)
            .fetch_optional(&mut *tx)
            .await?;
        tx.rollback().await?;
        return Ok(if now_on == Some(to) {
            Moved::AlreadyThere
        } else {
            Moved::No
        });
    }
    sqlx::query(
        "UPDATE backup_targets
            SET server_id = $3,
                next_run_at = GREATEST(next_run_at, now() + make_interval(secs => $4::double precision))
          WHERE app_id = $1 AND server_id = $2",
    )
    .bind(app)
    .bind(from)
    .bind(to)
    .bind(backup_hold_secs as f64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Moved::Yes)
}

/// Switches off the scheduled backups of the app's targets on the new server whose data this
/// run did not restore there: a backup of the new, empty data would succeed, and retention
/// would delete the last copies of the real data. Targets of an app that never moved are left
/// alone. The Owner turns them on again from the backups page.
pub async fn hold_unrestored(pool: &PgPool, recovery: Uuid, app: Uuid) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE backup_targets t SET enabled = false
           FROM recovery_steps s JOIN recoveries r ON r.id = s.recovery_id
          WHERE r.id = $1 AND s.app_id = $2 AND s.kind = 'restore' AND s.status <> 'ok'
            AND t.id = s.target_id AND t.server_id = r.to_server_id",
    )
    .bind(recovery)
    .bind(app)
    .execute(pool)
    .await?
    .rows_affected())
}

/// The targets `hold_unrestored` covers that are still switched off, as (app, data) names.
pub async fn held_targets(
    pool: &PgPool,
    recovery: Uuid,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.app_name, s.label
           FROM recovery_steps s JOIN recoveries r ON r.id = s.recovery_id
           JOIN backup_targets t ON t.id = s.target_id
          WHERE r.id = $1 AND s.kind = 'restore' AND s.status <> 'ok'
            AND t.server_id = r.to_server_id AND NOT t.enabled
          ORDER BY s.app_name, s.label",
    )
    .bind(recovery)
    .fetch_all(pool)
    .await
}

/// How the newest backup of `target` that ended at or after `since_ms` (unix milliseconds)
/// ended: whole seconds would let a backup that failed a moment before the request count:
/// `Some(Ok(()))` succeeded, `Some(Err(code))` failed, `None` nothing has ended yet.
pub async fn backup_outcome(
    pool: &PgPool,
    target: Uuid,
    since_ms: i64,
) -> Result<Option<Result<(), String>>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT status, error_code FROM backups
          WHERE target_id = $1 AND status IN ('succeeded', 'failed')
            AND finished_at >= to_timestamp($2::double precision / 1000.0)
          ORDER BY finished_at DESC LIMIT 1",
    )
    .bind(target)
    .bind(since_ms as f64)
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        let status: String = r.try_get("status")?;
        let code: Option<String> = r.try_get("error_code")?;
        Ok(if status == "succeeded" {
            Ok(())
        } else {
            Err(code.unwrap_or_else(|| "backup_failed".to_owned()))
        })
    })
    .transpose()
}

/// True while a backup of `target` is waiting for the worker or running.
pub async fn backup_active(pool: &PgPool, target: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM backups WHERE target_id = $1 AND status IN ('due', 'running'))",
    )
    .bind(target)
    .fetch_one(pool)
    .await
}

/// True while a running recovery still has steps to run for the app. A deploy or rollback
/// started by anyone else waits until then, so none can switch the app under the recovery.
pub async fn app_reserved<'e>(
    db: impl sqlx::PgExecutor<'e>,
    app: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM recovery_steps s JOIN recoveries r ON r.id = s.recovery_id
                         WHERE r.status = 'running' AND s.app_id = $1
                           AND s.status IN ('pending', 'running'))",
    )
    .bind(app)
    .fetch_one(db)
    .await
}
