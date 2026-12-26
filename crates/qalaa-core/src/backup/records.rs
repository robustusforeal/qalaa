//! Persistence for backup storage, targets, backups, restore drills and audit exports.
//! All queries use placeholders. The store keys are kept only as ciphertext. Times cross
//! the database boundary as unix seconds, so the scheduling logic stays pure.

use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use crate::auth::AuthError;
use crate::auth::crypto::SecretBox;
use crate::backup::schedule::{Finished, Frequency, Schedule, next_drill_after};
use crate::backup::spec::{
    Kind, valid_db_name, valid_docker_name, valid_ident, valid_image, valid_table,
};
use crate::secret::Secret;

pub(crate) fn aad(kind: &str) -> Vec<u8> {
    format!("backup-storage:{kind}").into_bytes()
}

// ---- storage ---------------------------------------------------------------

/// What a page may show. No keys.
#[derive(Debug, Clone)]
pub struct StorageView {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub path_style: bool,
    pub object_lock_days: Option<u32>,
    pub audit_next_at: i64,
    pub audit_last_error: Option<String>,
}

pub struct StorageConfig {
    pub view: StorageView,
    pub access_key: Secret,
    pub secret_key: Secret,
}

pub struct NewStorage<'a> {
    pub endpoint: &'a str,
    pub region: &'a str,
    pub bucket: &'a str,
    pub path_style: bool,
    pub object_lock_days: Option<u32>,
    /// Empty keeps the saved key.
    pub access_key: &'a str,
    pub secret_key: &'a str,
}

#[derive(Debug, thiserror::Error)]
pub enum BackupDbError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("a stored secret could not be handled")]
    Crypto(#[from] AuthError),
    #[error("the keys are required the first time")]
    KeysRequired,
}

fn view_of(r: &PgRow) -> Result<StorageView, sqlx::Error> {
    let lock: Option<i32> = r.try_get("object_lock_days")?;
    Ok(StorageView {
        endpoint: r.try_get("endpoint")?,
        region: r.try_get("region")?,
        bucket: r.try_get("bucket")?,
        path_style: r.try_get("path_style")?,
        object_lock_days: lock.and_then(|d| u32::try_from(d).ok()),
        audit_next_at: r.try_get("next_at")?,
        audit_last_error: r.try_get("audit_last_error_code")?,
    })
}

const STORAGE_COLS: &str = "endpoint, region, bucket, path_style, object_lock_days, \
     extract(epoch from audit_export_next_at)::bigint AS next_at, audit_last_error_code";

pub async fn get_storage(pool: &PgPool) -> Result<Option<StorageView>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {STORAGE_COLS} FROM backup_storage"
    )))
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(view_of)
    .transpose()
}

pub async fn load_storage(
    pool: &PgPool,
    vault: &SecretBox,
) -> Result<Option<StorageConfig>, BackupDbError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {STORAGE_COLS}, access_key_enc, secret_key_enc FROM backup_storage"
    )))
    .fetch_optional(pool)
    .await?;
    let Some(r) = row else { return Ok(None) };
    let open = |col: &str, what: &str| -> Result<Secret, BackupDbError> {
        let sealed: Vec<u8> = r.try_get(col)?;
        let raw = vault.open(&sealed, &aad(what))?;
        String::from_utf8(raw)
            .map(Secret::new)
            .map_err(|_| BackupDbError::Crypto(AuthError::Crypto))
    };
    Ok(Some(StorageConfig {
        view: view_of(&r)?,
        access_key: open("access_key_enc", "access")?,
        secret_key: open("secret_key_enc", "secret")?,
    }))
}

/// Saves the one store. A blank key keeps the saved one, so the form never has to show it.
pub async fn save_storage(
    pool: &PgPool,
    vault: &SecretBox,
    s: &NewStorage<'_>,
) -> Result<(), BackupDbError> {
    let existing = load_storage(pool, vault).await?;
    let pick = |new: &str, old: Option<&Secret>| -> Result<String, BackupDbError> {
        if !new.is_empty() {
            Ok(new.to_owned())
        } else {
            old.map(|o| o.expose().to_owned())
                .ok_or(BackupDbError::KeysRequired)
        }
    };
    let access = pick(s.access_key, existing.as_ref().map(|e| &e.access_key))?;
    let secret = pick(s.secret_key, existing.as_ref().map(|e| &e.secret_key))?;
    let access_enc = vault.seal(access.as_bytes(), &aad("access"))?;
    let secret_enc = vault.seal(secret.as_bytes(), &aad("secret"))?;
    let mut tx = pool.begin().await?;
    // Changing the endpoint or bucket leaves the stored objects behind. Remember where
    // they are, so retention does not delete their rows against the new store.
    sqlx::query(
        "UPDATE backups b SET store = s.endpoint || ' ' || s.bucket FROM backup_storage s
          WHERE b.store IS NULL AND b.object_key IS NOT NULL
            AND (s.endpoint <> $1 OR s.bucket <> $2)",
    )
    .bind(s.endpoint)
    .bind(s.bucket)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO backup_storage
             (singleton, endpoint, region, bucket, path_style, access_key_enc, secret_key_enc, object_lock_days)
         VALUES (true, $1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (singleton) DO UPDATE SET
             endpoint = EXCLUDED.endpoint, region = EXCLUDED.region, bucket = EXCLUDED.bucket,
             path_style = EXCLUDED.path_style, access_key_enc = EXCLUDED.access_key_enc,
             secret_key_enc = EXCLUDED.secret_key_enc, object_lock_days = EXCLUDED.object_lock_days,
             updated_at = now()",
    )
    .bind(s.endpoint)
    .bind(s.region)
    .bind(s.bucket)
    .bind(s.path_style)
    .bind(access_enc)
    .bind(secret_enc)
    .bind(s.object_lock_days.map(|d| i32::try_from(d).unwrap_or(i32::MAX)))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Backups that have an object in some store.
pub async fn stored_backups(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM backups WHERE object_key IS NOT NULL)
              + (SELECT count(*) FROM kept_backups)",
    )
    .fetch_one(pool)
    .await
}

// ---- targets ---------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Target {
    pub id: Uuid,
    pub app_id: Uuid,
    pub app_name: String,
    pub server_id: Uuid,
    pub name: String,
    pub kind: Kind,
    pub container: String,
    pub db_name: String,
    pub db_user: String,
    pub password_env: String,
    pub volume: String,
    /// Volume: freeze the app while the volume is copied.
    pub pause_app: bool,
    /// The app's current container, read with the target.
    pub app_container: Option<String>,
    pub schedule: Schedule,
    pub retention: u32,
    pub enabled: bool,
    pub next_run_at: i64,
    pub drill_enabled: bool,
    pub drill_every_days: u32,
    pub drill_server_id: Option<Uuid>,
    pub drill_image: String,
    pub drill_table: Option<String>,
    pub next_drill_at: i64,
}

const TARGET_COLS: &str = "t.id, t.app_id, a.name AS app_name, t.server_id, t.name, t.kind, \
     COALESCE(t.container, '') AS container, COALESCE(t.db_name, '') AS db_name, \
     COALESCE(t.db_user, '') AS db_user, COALESCE(t.password_env, '') AS password_env, \
     COALESCE(t.volume, '') AS volume, t.pause_app, a.current_container AS app_container, \
     t.frequency, t.at_hour, t.at_minute, t.retention, \
     t.enabled, extract(epoch from t.next_run_at)::bigint AS next_run, t.drill_enabled, \
     t.drill_every_days, t.drill_server_id, t.drill_image, t.drill_table, \
     extract(epoch from t.next_drill_at)::bigint AS next_drill";

fn target_of(r: &PgRow) -> Result<Target, sqlx::Error> {
    let bad = |what: &str| sqlx::Error::Decode(format!("invalid stored {what}").into());
    let kind: String = r.try_get("kind")?;
    let freq: String = r.try_get("frequency")?;
    let hour: i16 = r.try_get("at_hour")?;
    let minute: i16 = r.try_get("at_minute")?;
    let retention: i32 = r.try_get("retention")?;
    let every: i32 = r.try_get("drill_every_days")?;
    Ok(Target {
        id: r.try_get("id")?,
        app_id: r.try_get("app_id")?,
        app_name: r.try_get("app_name")?,
        server_id: r.try_get("server_id")?,
        name: r.try_get("name")?,
        kind: Kind::parse(&kind).ok_or_else(|| bad("kind"))?,
        container: r.try_get("container")?,
        db_name: r.try_get("db_name")?,
        db_user: r.try_get("db_user")?,
        password_env: r.try_get("password_env")?,
        volume: r.try_get("volume")?,
        pause_app: r.try_get("pause_app")?,
        app_container: r.try_get("app_container")?,
        schedule: Schedule::new(
            Frequency::parse(&freq).ok_or_else(|| bad("frequency"))?,
            u8::try_from(hour).map_err(|_| bad("hour"))?,
            u8::try_from(minute).map_err(|_| bad("minute"))?,
        )
        .map_err(|_| bad("time"))?,
        retention: u32::try_from(retention).map_err(|_| bad("retention"))?,
        enabled: r.try_get("enabled")?,
        next_run_at: r.try_get("next_run")?,
        drill_enabled: r.try_get("drill_enabled")?,
        drill_every_days: u32::try_from(every).map_err(|_| bad("drill interval"))?,
        drill_server_id: r.try_get("drill_server_id")?,
        drill_image: r.try_get("drill_image")?,
        drill_table: r.try_get("drill_table")?,
        next_drill_at: r.try_get("next_drill")?,
    })
}

/// A target as the form delivers it, before checks.
#[derive(Debug, Clone, Default)]
pub struct TargetInput {
    pub app_id: Uuid,
    pub server_id: Uuid,
    pub name: String,
    pub kind: String,
    pub container: String,
    pub db_name: String,
    pub db_user: String,
    pub password_env: String,
    pub volume: String,
    pub pause_app: bool,
    pub frequency: String,
    pub hour: String,
    pub minute: String,
    pub retention: String,
    pub drill_enabled: bool,
    pub drill_every_days: String,
    pub drill_server_id: Option<Uuid>,
    pub drill_image: String,
    pub drill_table: String,
}

#[derive(Debug, Clone)]
pub struct NewTarget {
    pub id: Uuid,
    pub input: TargetInput,
    pub kind: Kind,
    pub schedule: Schedule,
    pub retention: u32,
    pub drill_every_days: u32,
}

fn num<T: std::str::FromStr>(s: &str, key: &'static str) -> Result<T, &'static str> {
    s.trim().parse::<T>().map_err(|_| key)
}

/// Checks a form. The error is a translation key.
pub fn validate_target(i: &TargetInput) -> Result<NewTarget, &'static str> {
    let name = i.name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err("backups.invalid.name");
    }
    let kind = Kind::parse(&i.kind).ok_or("backups.invalid.kind")?;
    match kind {
        Kind::Volume => {
            if !valid_docker_name(&i.volume) {
                return Err("backups.invalid.volume");
            }
        }
        Kind::Postgres | Kind::Mysql => {
            if !valid_docker_name(&i.container)
                || !valid_db_name(&i.db_name)
                || !valid_db_name(&i.db_user)
            {
                return Err("backups.invalid.database");
            }
            if kind == Kind::Mysql && !valid_ident(&i.password_env) {
                return Err("backups.invalid.password_env");
            }
        }
    }
    let frequency = Frequency::parse(&i.frequency).ok_or("backups.invalid.time")?;
    let schedule = Schedule::new(
        frequency,
        if frequency == Frequency::Daily {
            num(&i.hour, "backups.invalid.time")?
        } else {
            0
        },
        num(&i.minute, "backups.invalid.time")?,
    )?;
    let retention: u32 = num(&i.retention, "backups.invalid.retention")?;
    if !(1..=365).contains(&retention) {
        return Err("backups.invalid.retention");
    }
    let drill_every_days: u32 = num(&i.drill_every_days, "backups.invalid.drill")?;
    if !(1..=90).contains(&drill_every_days) {
        return Err("backups.invalid.drill");
    }
    if !valid_image(&i.drill_image) {
        return Err("backups.invalid.drill");
    }
    let table = i.drill_table.trim();
    if !table.is_empty() && !valid_table(table) {
        return Err("backups.invalid.drill");
    }
    Ok(NewTarget {
        id: Uuid::new_v4(),
        input: TargetInput {
            name: name.to_owned(),
            drill_table: table.to_owned(),
            ..i.clone()
        },
        kind,
        schedule,
        retention,
        drill_every_days,
    })
}

fn empty_none(s: &str) -> Option<&str> {
    (!s.trim().is_empty()).then_some(s.trim())
}

/// False if the app already has a target of that name. `now` is unix seconds.
pub async fn create_target(pool: &PgPool, t: &NewTarget, now: i64) -> Result<bool, sqlx::Error> {
    let i = &t.input;
    let uses_db = t.kind != Kind::Volume;
    let r = sqlx::query(
        "INSERT INTO backup_targets
             (id, app_id, server_id, name, kind, container, db_name, db_user, password_env, volume,
              frequency, at_hour, at_minute, retention, next_run_at, drill_enabled, drill_every_days,
              drill_server_id, drill_image, drill_table, next_drill_at, pause_app)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, to_timestamp($15::double precision),
                 $16, $17, $18, $19, $20, to_timestamp($21::double precision), $22)
         ON CONFLICT (app_id, name) DO NOTHING",
    )
    .bind(t.id)
    .bind(i.app_id)
    .bind(i.server_id)
    .bind(&i.name)
    .bind(t.kind.as_str())
    .bind(uses_db.then(|| empty_none(&i.container)).flatten())
    .bind(uses_db.then(|| empty_none(&i.db_name)).flatten())
    .bind(uses_db.then(|| empty_none(&i.db_user)).flatten())
    .bind((t.kind == Kind::Mysql).then(|| empty_none(&i.password_env)).flatten())
    .bind((!uses_db).then(|| empty_none(&i.volume)).flatten())
    .bind(t.schedule.frequency.as_str())
    .bind(i16::from(t.schedule.hour))
    .bind(i16::from(t.schedule.minute))
    .bind(i32::try_from(t.retention).unwrap_or(i32::MAX))
    .bind(t.schedule.next_after(now) as f64)
    .bind(i.drill_enabled)
    .bind(i32::try_from(t.drill_every_days).unwrap_or(i32::MAX))
    .bind(i.drill_server_id)
    .bind(&i.drill_image)
    .bind(empty_none(&i.drill_table))
    .bind(next_drill_after(now, t.drill_every_days) as f64)
    .bind(i.pause_app && t.kind == Kind::Volume)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn list_targets(pool: &PgPool) -> Result<Vec<Target>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {TARGET_COLS} FROM backup_targets t JOIN apps a ON a.id = t.app_id ORDER BY a.name, t.name"
    )))
    .fetch_all(pool)
    .await?
    .iter()
    .map(target_of)
    .collect()
}

pub async fn get_target(pool: &PgPool, id: Uuid) -> Result<Option<Target>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {TARGET_COLS} FROM backup_targets t JOIN apps a ON a.id = t.app_id WHERE t.id = $1"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(target_of)
    .transpose()
}

pub async fn delete_target(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM backup_targets WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected()
        == 1)
}

/// Pauses or resumes. A resumed target next runs at `next_run`; a running one keeps its
/// own time.
pub async fn set_enabled(
    pool: &PgPool,
    id: Uuid,
    on: bool,
    next_run: i64,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE backup_targets SET enabled = $2,
                next_run_at = CASE WHEN $2 AND NOT enabled
                                   THEN to_timestamp($3::double precision) ELSE next_run_at END
          WHERE id = $1",
    )
    .bind(id)
    .bind(on)
    .bind(next_run as f64)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// Saves the schedule, retention and drill settings of a target. The source and the
/// history stay. The next drill moves only if its interval changed.
pub async fn update_target(
    pool: &PgPool,
    id: Uuid,
    t: &NewTarget,
    now: i64,
) -> Result<bool, sqlx::Error> {
    let i = &t.input;
    Ok(sqlx::query(
        "UPDATE backup_targets SET frequency = $2, at_hour = $3, at_minute = $4, retention = $5,
                next_run_at = to_timestamp($6::double precision), drill_enabled = $7,
                next_drill_at = CASE WHEN drill_every_days <> $8
                                     THEN to_timestamp($9::double precision) ELSE next_drill_at END,
                drill_every_days = $8, drill_server_id = $10, drill_image = $11, drill_table = $12
          WHERE id = $1",
    )
    .bind(id)
    .bind(t.schedule.frequency.as_str())
    .bind(i16::from(t.schedule.hour))
    .bind(i16::from(t.schedule.minute))
    .bind(i32::try_from(t.retention).unwrap_or(i32::MAX))
    .bind(t.schedule.next_after(now) as f64)
    .bind(i.drill_enabled)
    .bind(i32::try_from(t.drill_every_days).unwrap_or(i32::MAX))
    .bind(next_drill_after(now, t.drill_every_days) as f64)
    .bind(i.drill_server_id)
    .bind(&i.drill_image)
    .bind(empty_none(&i.drill_table))
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// Binds every encrypted frame of a backup to the backup it belongs to.
pub fn backup_context(backup: Uuid) -> Vec<u8> {
    let mut c = b"backup:".to_vec();
    c.extend_from_slice(backup.as_bytes());
    c
}

pub fn backup_object_key(target: Uuid, backup: Uuid, now: i64) -> String {
    format!(
        "backups/{target}/{}-{backup}.qbk",
        crate::backup::sigv4::day_stamp(now)
    )
}

/// The context and key of an audit export file, derived from the ids it covers.
pub fn audit_context(first_id: i64, last_id: i64) -> Vec<u8> {
    let mut c = b"audit-export:".to_vec();
    c.extend_from_slice(&first_id.to_be_bytes());
    c.extend_from_slice(&last_id.to_be_bytes());
    c
}

pub fn audit_object_key(first_id: i64, last_id: i64, now: i64) -> String {
    format!(
        "audit/{}-{first_id}-{last_id}.jsonl.gz.qbk",
        crate::backup::sigv4::day_stamp(now)
    )
}

// ---- scheduler -------------------------------------------------------------

/// Queues a backup for every target that is due and moves its next run forward, in one
/// transaction that holds the target rows. `FOR UPDATE SKIP LOCKED` plus the commit mean
/// a due target is claimed by exactly one caller; the unique index on active backups
/// covers the case where the previous one is still running (that slot is skipped).
/// Returns the number of backups queued.
pub async fn enqueue_due_backups(pool: &PgPool, now: i64) -> Result<usize, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let due = sqlx::query(
        "SELECT id, frequency, at_hour, at_minute FROM backup_targets
          WHERE enabled AND next_run_at <= to_timestamp($1::double precision)
          FOR UPDATE SKIP LOCKED",
    )
    .bind(now as f64)
    .fetch_all(&mut *tx)
    .await?;
    let mut queued = 0;
    for r in &due {
        let id: Uuid = r.try_get("id")?;
        let freq: String = r.try_get("frequency")?;
        let hour: i16 = r.try_get("at_hour")?;
        let minute: i16 = r.try_get("at_minute")?;
        let sched = Frequency::parse(&freq).and_then(|f| {
            Schedule::new(f, u8::try_from(hour).ok()?, u8::try_from(minute).ok()?).ok()
        });
        let Some(sched) = sched else {
            tracing::error!("backup target {id} has an invalid schedule and is skipped");
            continue;
        };
        sqlx::query(
            "UPDATE backup_targets SET next_run_at = to_timestamp($2::double precision) WHERE id = $1",
        )
        .bind(id)
        .bind(sched.next_after(now) as f64)
        .execute(&mut *tx)
        .await?;
        queued += insert_backup(&mut tx, id, "schedule", None).await?;
    }
    tx.commit().await?;
    Ok(queued)
}

async fn insert_backup(
    tx: &mut sqlx::PgConnection,
    target: Uuid,
    trigger: &str,
    by: Option<Uuid>,
) -> Result<usize, sqlx::Error> {
    let r = sqlx::query(
        "INSERT INTO backups (id, target_id, status, trigger, requested_by)
         VALUES ($1, $2, 'due', $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .bind(trigger)
    .bind(by)
    .execute(tx)
    .await?;
    Ok(usize::try_from(r.rows_affected()).unwrap_or(0))
}

/// "Back up now". False if the target already has a backup waiting or running.
pub async fn enqueue_backup_now(
    pool: &PgPool,
    target: Uuid,
    by: Uuid,
) -> Result<bool, sqlx::Error> {
    let mut c = pool.acquire().await?;
    Ok(insert_backup(&mut c, target, "manual", Some(by)).await? == 1)
}

/// Queues a restore drill for every target whose drill is due and that has a successful
/// backup to restore. Same claim rules as `enqueue_due_backups`.
pub async fn enqueue_due_drills(pool: &PgPool, now: i64) -> Result<usize, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let due = sqlx::query(
        "SELECT t.id, t.drill_every_days FROM backup_targets t
          WHERE t.enabled AND t.drill_enabled AND t.next_drill_at <= to_timestamp($1::double precision)
            AND EXISTS (SELECT 1 FROM backups b WHERE b.target_id = t.id AND b.status = 'succeeded')
          FOR UPDATE OF t SKIP LOCKED",
    )
    .bind(now as f64)
    .fetch_all(&mut *tx)
    .await?;
    let mut queued = 0;
    for r in &due {
        let id: Uuid = r.try_get("id")?;
        let days: i32 = r.try_get("drill_every_days")?;
        sqlx::query(
            "UPDATE backup_targets SET next_drill_at = to_timestamp($2::double precision) WHERE id = $1",
        )
        .bind(id)
        .bind(next_drill_after(now, u32::try_from(days).unwrap_or(7)) as f64)
        .execute(&mut *tx)
        .await?;
        queued += insert_drill(&mut tx, id, "schedule", None).await?;
    }
    tx.commit().await?;
    Ok(queued)
}

async fn insert_drill(
    tx: &mut sqlx::PgConnection,
    target: Uuid,
    trigger: &str,
    by: Option<Uuid>,
) -> Result<usize, sqlx::Error> {
    let r = sqlx::query(
        "INSERT INTO backup_drills (id, target_id, status, trigger, requested_by)
         VALUES ($1, $2, 'due', $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .bind(trigger)
    .bind(by)
    .execute(tx)
    .await?;
    Ok(usize::try_from(r.rows_affected()).unwrap_or(0))
}

pub async fn enqueue_drill_now(pool: &PgPool, target: Uuid, by: Uuid) -> Result<bool, sqlx::Error> {
    let mut c = pool.acquire().await?;
    Ok(insert_drill(&mut c, target, "manual", Some(by)).await? == 1)
}

// ---- backups ---------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct BackupRow {
    pub id: Uuid,
    pub target_id: Uuid,
    pub target_name: String,
    pub app_name: String,
    pub status: String,
    pub trigger: String,
    pub object_key: Option<String>,
    pub size_bytes: Option<i64>,
    pub sha256: Option<String>,
    pub error_code: Option<String>,
    pub error_detail: Option<String>,
    pub created_at: i64,
    pub finished_at: Option<i64>,
}

const BACKUP_COLS: &str = "b.id, b.target_id, t.name AS target_name, a.name AS app_name, b.status, \
     b.trigger, b.object_key, b.size_bytes, b.sha256, b.error_code, b.error_detail, \
     extract(epoch from b.created_at)::bigint AS created, \
     extract(epoch from b.finished_at)::bigint AS finished";
const BACKUP_FROM: &str = "FROM backups b JOIN backup_targets t ON t.id = b.target_id \
     JOIN apps a ON a.id = t.app_id";

fn backup_of(r: &PgRow) -> Result<BackupRow, sqlx::Error> {
    Ok(BackupRow {
        id: r.try_get("id")?,
        target_id: r.try_get("target_id")?,
        target_name: r.try_get("target_name")?,
        app_name: r.try_get("app_name")?,
        status: r.try_get("status")?,
        trigger: r.try_get("trigger")?,
        object_key: r.try_get("object_key")?,
        size_bytes: r.try_get("size_bytes")?,
        sha256: r.try_get("sha256")?,
        error_code: r.try_get("error_code")?,
        error_detail: r.try_get("error_detail")?,
        created_at: r.try_get("created")?,
        finished_at: r.try_get("finished")?,
    })
}

/// Takes the oldest waiting backup. Atomic: two workers never get the same one.
pub async fn claim_next_backup(pool: &PgPool) -> Result<Option<BackupRow>, sqlx::Error> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "UPDATE backups SET status = 'running', started_at = now()
          WHERE id = (SELECT id FROM backups WHERE status = 'due'
                       ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
          RETURNING id",
    )
    .fetch_optional(pool)
    .await?;
    match id {
        Some(id) => get_backup(pool, id).await,
        None => Ok(None),
    }
}

pub async fn get_backup(pool: &PgPool, id: Uuid) -> Result<Option<BackupRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {BACKUP_COLS} {BACKUP_FROM} WHERE b.id = $1"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(backup_of)
    .transpose()
}

/// The newest backups first; with `before`, only those older than that one.
pub async fn list_backups(
    pool: &PgPool,
    limit: i64,
    before: Option<Uuid>,
) -> Result<Vec<BackupRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {BACKUP_COLS} {BACKUP_FROM}
          WHERE $2::uuid IS NULL
             OR (b.created_at, b.id) < (SELECT created_at, id FROM backups WHERE id = $2)
          ORDER BY b.created_at DESC, b.id DESC LIMIT $1"
    )))
    .bind(limit)
    .bind(before)
    .fetch_all(pool)
    .await?
    .iter()
    .map(backup_of)
    .collect()
}

/// Copies the app's finished backups aside before the delete that cascades them. Run it in
/// the delete's transaction.
pub async fn keep_records(db: impl sqlx::PgExecutor<'_>, app: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO kept_backups
             (id, app_name, target_name, kind, object_key, size_bytes, sha256, created_at)
         SELECT b.id, a.name, t.name, t.kind, b.object_key, b.size_bytes, b.sha256, b.created_at
           FROM backups b JOIN backup_targets t ON t.id = b.target_id
           JOIN apps a ON a.id = t.app_id
          WHERE t.app_id = $1 AND b.status = 'succeeded' AND b.object_key IS NOT NULL
            AND b.size_bytes IS NOT NULL AND b.sha256 IS NOT NULL",
    )
    .bind(app)
    .execute(db)
    .await?;
    Ok(())
}

#[derive(Debug, sqlx::FromRow)]
pub struct KeptBackup {
    pub id: Uuid,
    pub app_name: String,
    pub target_name: String,
    pub size_bytes: i64,
    pub created_at: i64,
}

pub async fn list_kept(pool: &PgPool) -> Result<Vec<KeptBackup>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, app_name, target_name, size_bytes,
                extract(epoch from created_at)::bigint AS created_at
           FROM kept_backups ORDER BY kept_backups.created_at DESC, id",
    )
    .fetch_all(pool)
    .await
}

/// What a download needs, for a backup of a live target or one kept after a delete.
#[derive(Debug, sqlx::FromRow)]
pub struct Downloadable {
    pub target_id: Option<Uuid>,
    pub kind: String,
    pub object_key: String,
    pub size_bytes: i64,
    pub sha256: String,
}

pub async fn downloadable(pool: &PgPool, id: Uuid) -> Result<Option<Downloadable>, sqlx::Error> {
    sqlx::query_as(
        "SELECT t.id AS target_id, t.kind, b.object_key, b.size_bytes, b.sha256
           FROM backups b JOIN backup_targets t ON t.id = b.target_id
          WHERE b.id = $1 AND b.status = 'succeeded' AND b.object_key IS NOT NULL
            AND b.size_bytes IS NOT NULL AND b.sha256 IS NOT NULL
         UNION ALL
         SELECT NULL, kind, object_key, size_bytes, sha256 FROM kept_backups WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

/// Finished backups that deleting this app (or stack, or database) takes off its targets.
pub async fn backup_count(pool: &PgPool, app: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM backups b JOIN backup_targets t ON t.id = b.target_id
         WHERE t.app_id = $1 AND b.status = 'succeeded'",
    )
    .bind(app)
    .fetch_one(pool)
    .await
}

pub async fn latest_succeeded(
    pool: &PgPool,
    target: Uuid,
) -> Result<Option<BackupRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {BACKUP_COLS} {BACKUP_FROM} WHERE b.target_id = $1 AND b.status = 'succeeded'
          ORDER BY b.finished_at DESC LIMIT 1"
    )))
    .bind(target)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(backup_of)
    .transpose()
}

pub struct BackupDone<'a> {
    pub key: &'a str,
    pub size: u64,
    pub sha256: &'a str,
}

/// Records the end of a running backup. False if it was not running any more.
pub async fn finish_backup(
    pool: &PgPool,
    id: Uuid,
    result: Result<BackupDone<'_>, (&str, &str)>,
) -> Result<bool, sqlx::Error> {
    let r = match result {
        Ok(d) => {
            sqlx::query(
                "UPDATE backups SET status = 'succeeded', finished_at = now(), object_key = $2,
                        size_bytes = $3, sha256 = $4
                  WHERE id = $1 AND status = 'running'",
            )
            .bind(id)
            .bind(d.key)
            .bind(i64::try_from(d.size).unwrap_or(i64::MAX))
            .bind(d.sha256)
            .execute(pool)
            .await?
        }
        Err((code, detail)) => {
            sqlx::query(
                "UPDATE backups SET status = 'failed', finished_at = now(), error_code = $2,
                        error_detail = $3
                  WHERE id = $1 AND status = 'running'",
            )
            .bind(id)
            .bind(code)
            .bind(detail.chars().take(2000).collect::<String>())
            .execute(pool)
            .await?
        }
    };
    Ok(r.rows_affected() == 1)
}

/// After a stop, jobs that were running will never finish. Marks them failed.
/// `(target, safety backup)` of every restore marked running. At start, before
/// `fail_interrupted`, these are the ones the last stop cut off.
pub async fn running_restores(pool: &PgPool) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT target_id, safety_backup_id FROM restores
          WHERE status = 'running' AND safety_backup_id IS NOT NULL",
    )
    .fetch_all(pool)
    .await
}

pub async fn fail_interrupted(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let a = sqlx::query(
        "UPDATE backups SET status = 'failed', finished_at = now(), error_code = 'interrupted'
          WHERE status = 'running'",
    )
    .execute(pool)
    .await?
    .rows_affected();
    let b = sqlx::query(
        "UPDATE backup_drills SET status = 'failed', finished_at = now(), error_code = 'interrupted'
          WHERE status = 'running'",
    )
    .execute(pool)
    .await?
    .rows_affected();
    let c = sqlx::query(
        "UPDATE restores SET status = 'failed', finished_at = now(), error_code = 'interrupted'
          WHERE status = 'running'",
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok(a + b + c)
}

// ---- restores --------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RestoreRow {
    pub id: Uuid,
    pub target_id: Uuid,
    pub target_name: String,
    pub app_name: String,
    pub backup_id: Option<Uuid>,
    pub safety_backup_id: Option<Uuid>,
    pub status: String,
    pub error_code: Option<String>,
    pub created_at: i64,
    pub finished_at: Option<i64>,
}

/// Starts a restore: in one transaction, a running restore and a running safety backup of
/// the same target. `None` while the app is deploying or restarting, or if the target already
/// has a backup, a restore or a safety backup waiting or running (the unique indexes decide, so two clicks make one restore).
pub async fn start_restore(
    pool: &PgPool,
    target: Uuid,
    backup: Uuid,
    by: Uuid,
) -> Result<Option<(Uuid, Uuid)>, sqlx::Error> {
    let (restore, safety) = (Uuid::new_v4(), Uuid::new_v4());
    let mut tx = pool.begin().await?;
    // The app row first, as a deploy takes it, so of a deploy and a restore only one starts.
    let leased: Option<bool> = sqlx::query_scalar(
        "SELECT COALESCE(a.restart_until > now(), false) FROM apps a
         JOIN backup_targets t ON t.app_id = a.id WHERE t.id = $1 FOR UPDATE OF a",
    )
    .bind(target)
    .fetch_optional(&mut *tx)
    .await?;
    let deploying: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM deployments d JOIN backup_targets t ON t.app_id = d.app_id
                         WHERE t.id = $1 AND d.status IN ('pending', 'running'))",
    )
    .bind(target)
    .fetch_one(&mut *tx)
    .await?;
    if leased != Some(false) || deploying {
        return Ok(None);
    }
    let s = sqlx::query(
        "INSERT INTO backups (id, target_id, status, trigger, requested_by, started_at)
         VALUES ($1, $2, 'running', 'manual', $3, now()) ON CONFLICT DO NOTHING",
    )
    .bind(safety)
    .bind(target)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    let r = sqlx::query(
        "INSERT INTO restores (id, target_id, backup_id, safety_backup_id, status, requested_by)
         VALUES ($1, $2, $3, $4, 'running', $5) ON CONFLICT DO NOTHING",
    )
    .bind(restore)
    .bind(target)
    .bind(backup)
    .bind(safety)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    if s.rows_affected() != 1 || r.rows_affected() != 1 {
        tx.rollback().await?;
        return Ok(None);
    }
    tx.commit().await?;
    Ok(Some((restore, safety)))
}

/// Records the end of a running restore. False if it was not running any more.
pub async fn finish_restore(
    pool: &PgPool,
    id: Uuid,
    result: Result<(), (&str, &str)>,
) -> Result<bool, sqlx::Error> {
    let (status, code, detail) = match result {
        Ok(()) => ("succeeded", None, None),
        Err((c, d)) => (
            "failed",
            Some(c),
            Some(d.chars().take(2000).collect::<String>()),
        ),
    };
    let r = sqlx::query(
        "UPDATE restores SET status = $2, finished_at = now(), error_code = $3, error_detail = $4
          WHERE id = $1 AND status = 'running'",
    )
    .bind(id)
    .bind(status)
    .bind(code)
    .bind(detail)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn get_restore(pool: &PgPool, id: Uuid) -> Result<Option<RestoreRow>, sqlx::Error> {
    let r = sqlx::query(
        "SELECT r.id, r.target_id, t.name AS target_name, a.name AS app_name, r.backup_id,
                r.safety_backup_id, r.status, r.error_code,
                extract(epoch from r.created_at)::bigint AS created,
                extract(epoch from r.finished_at)::bigint AS finished
           FROM restores r JOIN backup_targets t ON t.id = r.target_id
           JOIN apps a ON a.id = t.app_id WHERE r.id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    r.map(|r| {
        Ok::<_, sqlx::Error>(RestoreRow {
            id: r.try_get("id")?,
            target_id: r.try_get("target_id")?,
            target_name: r.try_get("target_name")?,
            app_name: r.try_get("app_name")?,
            backup_id: r.try_get("backup_id")?,
            safety_backup_id: r.try_get("safety_backup_id")?,
            status: r.try_get("status")?,
            error_code: r.try_get("error_code")?,
            created_at: r.try_get("created")?,
            finished_at: r.try_get("finished")?,
        })
    })
    .transpose()
}

/// Successful backups beyond the retention count, and old failures: `(id, object key)`.
/// Call only after a new backup succeeded.
pub async fn retention_candidates(
    pool: &PgPool,
    target: Uuid,
    keep: u32,
) -> Result<Vec<(Uuid, Option<String>)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, status = 'succeeded' AS ok, object_key,
                extract(epoch from finished_at)::bigint AS finished
           FROM backups WHERE target_id = $1 AND status IN ('succeeded', 'failed')
            AND finished_at IS NOT NULL
            AND (store IS NULL OR store = (SELECT endpoint || ' ' || bucket FROM backup_storage))",
    )
    .bind(target)
    .fetch_all(pool)
    .await?;
    let mut keys = std::collections::HashMap::new();
    let mut all = Vec::new();
    for r in &rows {
        let id: Uuid = r.try_get("id")?;
        keys.insert(id, r.try_get::<Option<String>, _>("object_key")?);
        all.push(Finished {
            id,
            finished_at: r.try_get("finished")?,
            succeeded: r.try_get("ok")?,
        });
    }
    // A backup a running recovery has yet to restore is kept, whatever the count says.
    let reserved: Vec<Uuid> = sqlx::query_scalar(
        "SELECT s.backup_id FROM recovery_steps s JOIN recoveries r ON r.id = s.recovery_id
          WHERE r.status = 'running' AND s.status IN ('pending', 'running')
            AND s.backup_id IS NOT NULL",
    )
    .fetch_all(pool)
    .await?;
    Ok(
        crate::backup::schedule::retention_victims(&all, keep as usize)
            .into_iter()
            .filter(|id| !reserved.contains(id))
            .map(|id| (id, keys.remove(&id).flatten()))
            .collect(),
    )
}

pub async fn delete_backup_row(pool: &PgPool, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM backups WHERE id = $1 AND status IN ('succeeded', 'failed')")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

// ---- drills ----------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DrillRow {
    pub id: Uuid,
    pub target_id: Uuid,
    pub target_name: String,
    pub app_name: String,
    pub status: String,
    pub trigger: String,
    pub rows_checked: Option<i64>,
    pub error_code: Option<String>,
    pub error_detail: Option<String>,
    pub created_at: i64,
    pub finished_at: Option<i64>,
}

const DRILL_COLS: &str = "d.id, d.target_id, t.name AS target_name, a.name AS app_name, d.status, \
     d.trigger, d.rows_checked, d.error_code, d.error_detail, \
     extract(epoch from d.created_at)::bigint AS created, \
     extract(epoch from d.finished_at)::bigint AS finished";
const DRILL_FROM: &str = "FROM backup_drills d JOIN backup_targets t ON t.id = d.target_id \
     JOIN apps a ON a.id = t.app_id";

fn drill_of(r: &PgRow) -> Result<DrillRow, sqlx::Error> {
    Ok(DrillRow {
        id: r.try_get("id")?,
        target_id: r.try_get("target_id")?,
        target_name: r.try_get("target_name")?,
        app_name: r.try_get("app_name")?,
        status: r.try_get("status")?,
        trigger: r.try_get("trigger")?,
        rows_checked: r.try_get("rows_checked")?,
        error_code: r.try_get("error_code")?,
        error_detail: r.try_get("error_detail")?,
        created_at: r.try_get("created")?,
        finished_at: r.try_get("finished")?,
    })
}

pub async fn claim_next_drill(pool: &PgPool) -> Result<Option<DrillRow>, sqlx::Error> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "UPDATE backup_drills SET status = 'running', started_at = now()
          WHERE id = (SELECT id FROM backup_drills WHERE status = 'due'
                       ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
          RETURNING id",
    )
    .fetch_optional(pool)
    .await?;
    let Some(id) = id else { return Ok(None) };
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {DRILL_COLS} {DRILL_FROM} WHERE d.id = $1"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(drill_of)
    .transpose()
}

pub async fn list_drills(pool: &PgPool, limit: i64) -> Result<Vec<DrillRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {DRILL_COLS} {DRILL_FROM} ORDER BY d.created_at DESC LIMIT $1"
    )))
    .bind(limit)
    .fetch_all(pool)
    .await?
    .iter()
    .map(drill_of)
    .collect()
}

pub async fn finish_drill(
    pool: &PgPool,
    id: Uuid,
    backup: Option<Uuid>,
    result: Result<i64, (&str, &str)>,
) -> Result<bool, sqlx::Error> {
    let r =
        match result {
            Ok(rows) => sqlx::query(
                "UPDATE backup_drills SET status = 'passed', finished_at = now(), backup_id = $2,
                        rows_checked = $3
                  WHERE id = $1 AND status = 'running'",
            )
            .bind(id)
            .bind(backup)
            .bind(rows)
            .execute(pool)
            .await?,
            Err((code, detail)) => sqlx::query(
                "UPDATE backup_drills SET status = 'failed', finished_at = now(), backup_id = $2,
                        error_code = $3, error_detail = $4
                  WHERE id = $1 AND status = 'running'",
            )
            .bind(id)
            .bind(backup)
            .bind(code)
            .bind(detail.chars().take(2000).collect::<String>())
            .execute(pool)
            .await?,
        };
    Ok(r.rows_affected() == 1)
}

/// Unix time of the newest successful backup and of the newest passed drill, per target.
pub async fn last_success_times(
    pool: &PgPool,
) -> Result<std::collections::HashMap<Uuid, (Option<i64>, Option<i64>)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT t.id,
                (SELECT extract(epoch from max(finished_at))::bigint FROM backups
                  WHERE target_id = t.id AND status = 'succeeded') AS backup,
                (SELECT extract(epoch from max(finished_at))::bigint FROM backup_drills
                  WHERE target_id = t.id AND status = 'passed') AS drill
           FROM backup_targets t",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok((
                r.try_get("id")?,
                (r.try_get("backup")?, r.try_get("drill")?),
            ))
        })
        .collect()
}

// ---- audit export ----------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ExportRow {
    pub id: i64,
    pub first_id: i64,
    pub last_id: i64,
    pub row_count: i64,
    pub object_key: String,
    pub file_sha256: String,
    pub prev_sha256: String,
    pub stored_size: i64,
    pub stored_sha256: String,
    pub created_at: i64,
    pub verified_at: Option<i64>,
    pub pruned_at: Option<i64>,
}

const EXPORT_COLS: &str = "id, first_id, last_id, row_count, object_key, file_sha256, prev_sha256, \
     stored_size, stored_sha256, extract(epoch from created_at)::bigint AS created, \
     extract(epoch from verified_at)::bigint AS verified, extract(epoch from pruned_at)::bigint AS pruned";

fn export_of(r: &PgRow) -> Result<ExportRow, sqlx::Error> {
    Ok(ExportRow {
        id: r.try_get("id")?,
        first_id: r.try_get("first_id")?,
        last_id: r.try_get("last_id")?,
        row_count: r.try_get("row_count")?,
        object_key: r.try_get("object_key")?,
        file_sha256: r.try_get("file_sha256")?,
        prev_sha256: r.try_get("prev_sha256")?,
        stored_size: r.try_get("stored_size")?,
        stored_sha256: r.try_get("stored_sha256")?,
        created_at: r.try_get("created")?,
        verified_at: r.try_get("verified")?,
        pruned_at: r.try_get("pruned")?,
    })
}

pub async fn list_exports(pool: &PgPool, limit: i64) -> Result<Vec<ExportRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {EXPORT_COLS} FROM audit_exports ORDER BY id DESC LIMIT $1"
    )))
    .bind(limit)
    .fetch_all(pool)
    .await?
    .iter()
    .map(export_of)
    .collect()
}

pub async fn last_export(pool: &PgPool) -> Result<Option<ExportRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {EXPORT_COLS} FROM audit_exports ORDER BY id DESC LIMIT 1"
    )))
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(export_of)
    .transpose()
}

/// Claims the daily audit export once: moves the next time forward only if it is due.
/// `force` is for the "export now" button.
pub async fn claim_audit_export(
    pool: &PgPool,
    now: i64,
    next: i64,
    force: bool,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE backup_storage
            SET audit_export_next_at = to_timestamp($2::double precision),
                audit_last_attempt_at = now()
          WHERE $3 OR audit_export_next_at <= to_timestamp($1::double precision)",
    )
    .bind(now as f64)
    .bind(next as f64)
    .bind(force)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

pub async fn set_audit_error(pool: &PgPool, code: Option<&str>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE backup_storage SET audit_last_error_code = $1")
        .bind(code)
        .execute(pool)
        .await?;
    Ok(())
}

/// Audit rows after `after_id` that are at least `quiet_secs` old, in id order. The quiet
/// time keeps a row that was started but committed late from being skipped.
pub async fn audit_rows_after(
    pool: &PgPool,
    after_id: i64,
    quiet_secs: i64,
    limit: i64,
) -> Result<Vec<(i64, serde_json::Value)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, to_jsonb(a) AS row FROM audit_log a
          WHERE id > $1 AND at <= now() - make_interval(secs => $2::double precision)
          ORDER BY id LIMIT $3",
    )
    .bind(after_id)
    .bind(quiet_secs as f64)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("id")?, r.try_get("row")?)))
        .collect()
}

pub struct NewExport<'a> {
    pub first_id: i64,
    pub last_id: i64,
    pub rows: i64,
    pub object_key: &'a str,
    pub file_sha256: &'a str,
    pub prev_sha256: &'a str,
    pub stored_size: i64,
    pub stored_sha256: &'a str,
}

pub async fn record_export(pool: &PgPool, e: &NewExport<'_>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO audit_exports
             (first_id, last_id, row_count, object_key, file_sha256, prev_sha256, stored_size, stored_sha256)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(e.first_id)
    .bind(e.last_id)
    .bind(e.rows)
    .bind(e.object_key)
    .bind(e.file_sha256)
    .bind(e.prev_sha256)
    .bind(e.stored_size)
    .bind(e.stored_sha256)
    .fetch_one(pool)
    .await
}

pub async fn mark_export_verified(pool: &PgPool, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE audit_exports SET verified_at = now() WHERE id = $1 AND verified_at IS NULL",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// The separate, logged prune step. The database function refuses to delete anything
/// that is not inside a verified export or is younger than `keep_days` (at least 365).
pub async fn prune_audit(pool: &PgPool, keep_days: i32) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT audit_prune_exported($1)")
        .bind(keep_days)
        .fetch_one(pool)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_TIME: i64 = 1_735_689_600; // 2025-01-01T00:00:00Z

    fn key_ids() -> (Uuid, Uuid) {
        (
            Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef),
            Uuid::from_u128(0xfedc_ba98_7654_3210_fedc_ba98_7654_3210),
        )
    }

    fn key_text_is_safe(key: &str) -> bool {
        !key.contains("..")
            && !key.contains("//")
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '/' | '.'))
    }

    #[test]
    fn backup_object_key_is_pinned() {
        let (target, backup) = key_ids();
        let key = backup_object_key(target, backup, KEY_TIME);
        assert_eq!(
            key,
            "backups/01234567-89ab-cdef-0123-456789abcdef/20250101-fedcba98-7654-3210-fedc-ba9876543210.qbk"
        );
        assert!(key_text_is_safe(&key));
    }

    #[test]
    fn backup_context_is_pinned_and_differs_per_backup() {
        let (_, backup) = key_ids();
        let mut want = b"backup:".to_vec();
        want.extend_from_slice(&[
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        assert_eq!(backup_context(backup), want);
        assert_ne!(
            backup_context(Uuid::from_u128(1)),
            backup_context(Uuid::from_u128(2))
        );
    }

    #[test]
    fn audit_object_key_is_pinned() {
        let key = audit_object_key(5, 9, KEY_TIME);
        assert_eq!(key, "audit/20250101-5-9.jsonl.gz.qbk");
        assert!(key_text_is_safe(&key));
    }

    #[test]
    fn audit_context_is_pinned_and_differs_per_range() {
        let mut want = b"audit-export:".to_vec();
        want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]);
        assert_eq!(audit_context(1, 2), want);
        assert_ne!(audit_context(1, 2), audit_context(1, 3));
        assert_ne!(audit_context(1, 2), audit_context(2, 2));
    }

    fn input() -> TargetInput {
        TargetInput {
            app_id: Uuid::nil(),
            server_id: Uuid::nil(),
            name: "main db".into(),
            kind: "postgres".into(),
            container: "app-db".into(),
            db_name: "app".into(),
            db_user: "postgres".into(),
            frequency: "daily".into(),
            hour: "3".into(),
            minute: "30".into(),
            retention: "7".into(),
            drill_enabled: true,
            drill_every_days: "7".into(),
            drill_image: "postgres:16-alpine".into(),
            ..TargetInput::default()
        }
    }

    #[test]
    fn a_normal_form_is_accepted() {
        let t = validate_target(&input()).unwrap();
        assert_eq!(t.retention, 7);
        assert_eq!(t.schedule.hour, 3);
    }

    #[test]
    fn hostile_names_never_pass() {
        for bad in ["a;b", "$(id)", "a b", "a`b`", "../x", "a\nb"] {
            let mut i = input();
            i.container = bad.into();
            assert_eq!(validate_target(&i).err(), Some("backups.invalid.database"));
            let mut i = input();
            i.db_name = bad.into();
            assert!(validate_target(&i).is_err());
            let mut i = input();
            i.kind = "volume".into();
            i.volume = bad.into();
            assert_eq!(validate_target(&i).err(), Some("backups.invalid.volume"));
        }
    }

    #[test]
    fn numbers_are_range_checked() {
        for (field, value) in [
            ("retention", "0"),
            ("retention", "366"),
            ("hour", "24"),
            ("minute", "60"),
            ("drill", "0"),
            ("drill", "91"),
        ] {
            let mut i = input();
            match field {
                "retention" => i.retention = value.into(),
                "hour" => i.hour = value.into(),
                "minute" => i.minute = value.into(),
                _ => i.drill_every_days = value.into(),
            }
            assert!(validate_target(&i).is_err(), "{field}={value}");
        }
    }

    #[test]
    fn mysql_needs_the_name_of_the_password_variable() {
        let mut i = input();
        i.kind = "mysql".into();
        assert_eq!(
            validate_target(&i).err(),
            Some("backups.invalid.password_env")
        );
        i.password_env = "MYSQL_ROOT_PASSWORD".into();
        assert!(validate_target(&i).is_ok());
        i.password_env = "A B".into();
        assert!(validate_target(&i).is_err());
    }
}
