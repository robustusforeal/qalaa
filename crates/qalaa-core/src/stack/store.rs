//! Persistence for stacks. A stack is an `apps` row (its sealed env holds the secrets, its
//! domains hang on it) plus one `app_stacks` row with the checked compose file and the
//! state of the last run, and `stack_routes` rows that say where a domain goes.
//! Placeholders only.

use std::collections::BTreeSet;

use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use crate::apps::CreateOutcome;

/// A deploy that stays `deploying` this long was cut off (a panel restart) and may be
/// started again.
const DEPLOYING_TIMEOUT_MINUTES: i32 = 30;

/// The image and digest of the backing app row. A stack has no image of its own; the
/// columns are required, and no deploy path of the apps reads them for a stack.
const PLACEHOLDER_IMAGE: &str = "stack";
const PLACEHOLDER_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Created,
    Deploying,
    Running,
    Stopped,
    Failed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Created => "created",
            Status::Deploying => "deploying",
            Status::Running => "running",
            Status::Stopped => "stopped",
            Status::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "created" => Some(Status::Created),
            "deploying" => Some(Status::Deploying),
            "running" => Some(Status::Running),
            "stopped" => Some(Status::Stopped),
            "failed" => Some(Status::Failed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StackRow {
    pub id: Uuid,
    pub name: String,
    pub server_id: Uuid,
    pub server_name: String,
    pub compose: String,
    pub status: Status,
    pub error_code: Option<String>,
    pub error: Option<String>,
}

const SELECT: &str = "SELECT a.id, a.name, a.server_id, s.name AS server_name, k.compose, \
     k.status, k.error_code, k.error \
     FROM app_stacks k JOIN apps a ON a.id = k.app_id JOIN servers s ON s.id = a.server_id";

fn row_of(r: &PgRow) -> Result<StackRow, sqlx::Error> {
    let status: String = r.try_get("status")?;
    Ok(StackRow {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        server_id: r.try_get("server_id")?,
        server_name: r.try_get("server_name")?,
        compose: r.try_get("compose")?,
        status: Status::parse(&status)
            .ok_or_else(|| sqlx::Error::Decode("invalid stored stack status".into()))?,
        error_code: r.try_get("error_code")?,
        error: r.try_get("error")?,
    })
}

pub struct NewStack<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub server_id: Uuid,
    /// The sealed env (the stack's secrets), empty to start with.
    pub env_enc: &'a [u8],
    /// The file as `stack::check` wrote it.
    pub compose: &'a str,
}

/// Inserts the app row and the stack row together.
pub async fn create(pool: &PgPool, n: &NewStack<'_>) -> Result<CreateOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let app = sqlx::query(
        "INSERT INTO apps (id, name, server_id, image_repo, pinned_digest, internal_port, health_path, env_enc)
         VALUES ($1, $2, $3, $4, $5, 80, '/', $6)",
    )
    .bind(n.id)
    .bind(n.name)
    .bind(n.server_id)
    .bind(PLACEHOLDER_IMAGE)
    .bind(PLACEHOLDER_DIGEST)
    .bind(n.env_enc)
    .execute(&mut *tx)
    .await;
    if let Err(e) = app {
        return match e.as_database_error() {
            Some(x) if x.is_unique_violation() => Ok(CreateOutcome::DuplicateName),
            Some(x) if x.is_foreign_key_violation() => Ok(CreateOutcome::NoServer),
            _ => Err(e),
        };
    }
    sqlx::query("INSERT INTO app_stacks (app_id, compose) VALUES ($1, $2)")
        .bind(n.id)
        .bind(n.compose)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(CreateOutcome::Created)
}

pub async fn list(pool: &PgPool) -> Result<Vec<StackRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} ORDER BY a.name")))
        .fetch_all(pool)
        .await?
        .iter()
        .map(row_of)
        .collect()
}

pub async fn get(pool: &PgPool, id: Uuid) -> Result<Option<StackRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE a.id = $1")))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(row_of)
        .transpose()
}

/// The ids of every stack, so the app list can leave them out.
pub async fn ids(pool: &PgPool) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT app_id FROM app_stacks")
        .fetch_all(pool)
        .await
}

pub async fn is_stack(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM app_stacks WHERE app_id = $1)")
        .bind(id)
        .fetch_one(pool)
        .await
}

/// Replaces the stored file. False if there is no such stack.
pub async fn set_compose(pool: &PgPool, id: Uuid, compose: &str) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("UPDATE app_stacks SET compose = $2, updated_at = now() WHERE app_id = $1")
            .bind(id)
            .bind(compose)
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}

/// How many files of successful deploys a stack keeps.
pub const KEPT_VERSIONS: i64 = 10;

/// Keeps `compose` as the newest version. The same file deployed again moves up, not twice.
pub async fn keep_version(pool: &PgPool, id: Uuid, compose: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM stack_versions WHERE app_id = $1 AND compose = $2")
        .bind(id)
        .bind(compose)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO stack_versions (app_id, compose) VALUES ($1, $2)")
        .bind(id)
        .bind(compose)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM stack_versions WHERE app_id = $1 AND id NOT IN
           (SELECT id FROM stack_versions WHERE app_id = $1 ORDER BY id DESC LIMIT $2)",
    )
    .bind(id)
    .bind(KEPT_VERSIONS)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// The kept versions, newest first: the id and when it was deployed (UTC).
pub async fn versions(pool: &PgPool, id: Uuid) -> Result<Vec<(i64, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, to_char(deployed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"')
           FROM stack_versions WHERE app_id = $1 ORDER BY id DESC",
    )
    .bind(id)
    .fetch_all(pool)
    .await
}

pub async fn version(pool: &PgPool, id: Uuid, version: i64) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT compose FROM stack_versions WHERE app_id = $1 AND id = $2")
        .bind(id)
        .bind(version)
        .fetch_optional(pool)
        .await
}

/// Marks the stack `deploying` unless another deploy is running. The single UPDATE is the
/// lock: of two requests at once only one changes a row.
pub async fn begin_deploy(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE app_stacks SET status = 'deploying', error_code = NULL, error = NULL, updated_at = now()
         WHERE app_id = $1
           AND (status <> 'deploying' OR updated_at < now() - make_interval(mins => $2))",
    )
    .bind(id)
    .bind(DEPLOYING_TIMEOUT_MINUTES)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// Records how a run ended. `error` must not hold a secret.
pub async fn set_status(
    pool: &PgPool,
    id: Uuid,
    status: Status,
    error_code: Option<&str>,
    error: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE app_stacks SET status = $2, error_code = $3, error = $4, updated_at = now(),
             serving = CASE $2 WHEN 'running' THEN true WHEN 'stopped' THEN false ELSE serving END
         WHERE app_id = $1",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(error_code)
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

/// Marks stacks left `deploying` by a stopped panel as failed, so stop and delete work
/// again. Called once at startup. What was serving stays routed.
pub async fn fail_interrupted(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE app_stacks SET status = 'failed', error_code = 'interrupted', error = NULL,
             updated_at = now()
         WHERE status = 'deploying'",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

/// Removes the stack and its app row. Domains, routes and the env go with it.
pub async fn delete(db: impl sqlx::PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    let n = sqlx::query(
        "DELETE FROM apps WHERE id = $1 AND EXISTS (SELECT 1 FROM app_stacks WHERE app_id = $1)",
    )
    .bind(id)
    .execute(db)
    .await?
    .rows_affected();
    Ok(n == 1)
}

// ---- routes ----------------------------------------------------------------

/// Sends a domain of the stack to a service. The domain row must already exist.
pub async fn add_route(
    pool: &PgPool,
    domain: Uuid,
    app: Uuid,
    service: &str,
    port: u16,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO stack_routes (domain_id, app_id, service, port) VALUES ($1, $2, $3, $4)",
    )
    .bind(domain)
    .bind(app)
    .bind(service)
    .bind(i32::from(port))
    .execute(pool)
    .await?;
    Ok(())
}

/// The service and port each domain of the stack goes to, by domain id.
pub async fn routes(pool: &PgPool, app: Uuid) -> Result<Vec<(Uuid, String, u16)>, sqlx::Error> {
    let rows = sqlx::query("SELECT domain_id, service, port FROM stack_routes WHERE app_id = $1")
        .bind(app)
        .fetch_all(pool)
        .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let port: i32 = r.try_get("port")?;
        out.push((
            r.try_get("domain_id")?,
            r.try_get("service")?,
            u16::try_from(port).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        ));
    }
    Ok(out)
}

/// The services that have a domain: they join the proxy's network when deployed.
pub async fn routed_services(pool: &PgPool, app: Uuid) -> Result<BTreeSet<String>, sqlx::Error> {
    Ok(routes(pool, app)
        .await?
        .into_iter()
        .map(|(_, service, _)| service)
        .collect())
}
