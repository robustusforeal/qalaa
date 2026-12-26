//! Persistence for managed databases. A database is an `apps` row (so backups, the
//! monitor and the encrypted env all work unchanged) plus one `managed_databases` row
//! that says it is a database and tracks its creation. Placeholders only.

use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use crate::database::Engine;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Creating,
    Running,
    Failed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Creating => "creating",
            Status::Running => "running",
            Status::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "creating" => Some(Status::Creating),
            "running" => Some(Status::Running),
            "failed" => Some(Status::Failed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DatabaseRow {
    pub id: Uuid,
    pub name: String,
    pub engine: Engine,
    pub server_id: Uuid,
    pub server_name: String,
    pub status: Status,
    pub error_code: Option<String>,
    pub error: Option<String>,
    pub has_backup: bool,
}

/// A database that stays `creating` this long was cut off by a panel restart.
const CREATING_TIMEOUT_MINUTES: i32 = 20;

const SELECT: &str = "SELECT a.id, a.name, m.engine, a.server_id, s.name AS server_name, \
     CASE WHEN m.status = 'creating' AND m.created_at < now() - make_interval(mins => $1) \
          THEN 'failed' ELSE m.status END AS status, \
     CASE WHEN m.status = 'creating' AND m.created_at < now() - make_interval(mins => $1) \
          THEN 'interrupted' ELSE m.error_code END AS error_code, \
     m.error, EXISTS (SELECT 1 FROM backup_targets t WHERE t.app_id = a.id) AS has_backup \
     FROM managed_databases m JOIN apps a ON a.id = m.app_id \
     JOIN servers s ON s.id = a.server_id";

fn row_of(r: &PgRow) -> Result<DatabaseRow, sqlx::Error> {
    let bad = |what: &str| sqlx::Error::Decode(format!("invalid stored {what}").into());
    let engine: String = r.try_get("engine")?;
    let status: String = r.try_get("status")?;
    Ok(DatabaseRow {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        engine: Engine::parse(&engine).map_err(|_| bad("engine"))?,
        server_id: r.try_get("server_id")?,
        server_name: r.try_get("server_name")?,
        status: Status::parse(&status).ok_or_else(|| bad("status"))?,
        error_code: r.try_get("error_code")?,
        error: r.try_get("error")?,
        has_backup: r.try_get("has_backup")?,
    })
}

pub struct NewDatabase<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub engine: Engine,
    pub server_id: Uuid,
    /// The sealed env, which holds the generated password.
    pub env_enc: &'a [u8],
    pub container: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CreateOutcome {
    Created,
    DuplicateName,
    NoServer,
}

/// Inserts the app row and the database row together.
pub async fn create(pool: &PgPool, d: &NewDatabase<'_>) -> Result<CreateOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let app = sqlx::query(
        "INSERT INTO apps (id, name, server_id, image_repo, pinned_digest, internal_port, health_path, env_enc)
         VALUES ($1, $2, $3, $4, $5, $6, '/', $7)",
    )
    .bind(d.id)
    .bind(d.name)
    .bind(d.server_id)
    .bind(d.engine.repo())
    .bind(d.engine.digest())
    .bind(i32::from(d.engine.port()))
    .bind(d.env_enc)
    .execute(&mut *tx)
    .await;
    if let Err(e) = app {
        return match e.as_database_error() {
            Some(x) if x.is_unique_violation() => Ok(CreateOutcome::DuplicateName),
            Some(x) if x.is_foreign_key_violation() => Ok(CreateOutcome::NoServer),
            _ => Err(e),
        };
    }
    sqlx::query("INSERT INTO managed_databases (app_id, engine, container) VALUES ($1, $2, $3)")
        .bind(d.id)
        .bind(d.engine.as_str())
        .bind(d.container)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(CreateOutcome::Created)
}

pub async fn list(pool: &PgPool) -> Result<Vec<DatabaseRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} ORDER BY a.name")))
        .bind(CREATING_TIMEOUT_MINUTES)
        .fetch_all(pool)
        .await?
        .iter()
        .map(row_of)
        .collect()
}

pub async fn get(pool: &PgPool, id: Uuid) -> Result<Option<DatabaseRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE a.id = $2")))
        .bind(CREATING_TIMEOUT_MINUTES)
        .bind(id)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(row_of)
        .transpose()
}

/// The ids of every database, so the app list can leave them out.
pub async fn ids(pool: &PgPool) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT app_id FROM managed_databases")
        .fetch_all(pool)
        .await
}

pub async fn is_database(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM managed_databases WHERE app_id = $1)")
        .bind(id)
        .fetch_one(pool)
        .await
}

/// Records how creation ended. `error` must not hold the password.
pub async fn set_status(
    pool: &PgPool,
    id: Uuid,
    status: Status,
    error_code: Option<&str>,
    error: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE managed_databases SET status = $2, error_code = $3, error = $4 WHERE app_id = $1",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(error_code)
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

/// Removes the database and its app row. Backup targets of the app go with it.
pub async fn delete(db: impl sqlx::PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    let n = sqlx::query("DELETE FROM apps WHERE id = $1 AND EXISTS (SELECT 1 FROM managed_databases WHERE app_id = $1)")
        .bind(id)
        .execute(db)
        .await?
        .rows_affected();
    Ok(n == 1)
}
