//! Persistence for builds, build settings, registry credentials and builder servers. All
//! queries use placeholders. The webhook secret, the deploy key and registry passwords
//! are stored only as ciphertext and are never returned to a page.

use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use crate::auth::AuthError;
use crate::auth::crypto::SecretBox;
use crate::secret::Secret;

/// Builds waiting for one app. More are refused, so a flood of pushes cannot grow the queue.
pub const MAX_QUEUED_PER_APP: i64 = 5;

pub(crate) fn aad(kind: &str, id: Uuid) -> Vec<u8> {
    let mut a = format!("{kind}:").into_bytes();
    a.extend_from_slice(id.as_bytes());
    a
}

pub fn seal_hook_secret(vault: &SecretBox, app: Uuid, s: &str) -> Result<Vec<u8>, AuthError> {
    vault.seal(s.as_bytes(), &aad("hook-secret", app))
}

pub fn open_hook_secret(vault: &SecretBox, app: Uuid, sealed: &[u8]) -> Result<Secret, AuthError> {
    let raw = vault.open(sealed, &aad("hook-secret", app))?;
    String::from_utf8(raw)
        .map(Secret::new)
        .map_err(|_| AuthError::Crypto)
}

pub fn seal_deploy_key(vault: &SecretBox, app: Uuid, key: &str) -> Result<Vec<u8>, AuthError> {
    vault.seal(key.as_bytes(), &aad("deploy-key", app))
}

pub fn open_deploy_key(vault: &SecretBox, app: Uuid, sealed: &[u8]) -> Result<Secret, AuthError> {
    let raw = vault.open(sealed, &aad("deploy-key", app))?;
    String::from_utf8(raw)
        .map(Secret::new)
        .map_err(|_| AuthError::Crypto)
}

fn seal_registry_password(vault: &SecretBox, id: Uuid, p: &str) -> Result<Vec<u8>, AuthError> {
    vault.seal(p.as_bytes(), &aad("registry", id))
}

// ---- builder servers -------------------------------------------------------

/// Marks or unmarks a server as a builder. False if the server does not exist.
pub async fn set_builder(pool: &PgPool, server: Uuid, on: bool) -> Result<bool, sqlx::Error> {
    if on {
        let r = sqlx::query(
            "INSERT INTO builder_servers (server_id) SELECT id FROM servers WHERE id = $1
             ON CONFLICT DO NOTHING",
        )
        .bind(server)
        .execute(pool)
        .await?;
        if r.rows_affected() == 1 {
            return Ok(true);
        }
        return sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM builder_servers WHERE server_id = $1)",
        )
        .bind(server)
        .fetch_one(pool)
        .await;
    }
    sqlx::query("DELETE FROM builder_servers WHERE server_id = $1")
        .bind(server)
        .execute(pool)
        .await?;
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1)")
        .bind(server)
        .fetch_one(pool)
        .await
}

pub async fn builder_ids(pool: &PgPool) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT server_id FROM builder_servers")
        .fetch_all(pool)
        .await
}

pub async fn is_builder(pool: &PgPool, server: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM builder_servers WHERE server_id = $1)")
        .bind(server)
        .fetch_one(pool)
        .await
}

// ---- registries ------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RegistryView {
    pub id: Uuid,
    pub host: String,
    pub username: Option<String>,
}

pub struct NewRegistry<'a> {
    pub id: Uuid,
    pub host: &'a str,
    /// User and password together, or neither.
    pub login: Option<(&'a str, &'a str)>,
}

/// False if the host is already registered.
pub async fn add_registry(
    pool: &PgPool,
    vault: &SecretBox,
    r: &NewRegistry<'_>,
) -> Result<bool, RegistryError> {
    let (user, sealed) = match r.login {
        Some((u, p)) => (Some(u), Some(seal_registry_password(vault, r.id, p)?)),
        None => (None, None),
    };
    let n = sqlx::query(
        "INSERT INTO registries (id, host, username, password_enc) VALUES ($1, $2, $3, $4)
         ON CONFLICT (host) DO NOTHING",
    )
    .bind(r.id)
    .bind(r.host)
    .bind(user)
    .bind(sealed)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(n == 1)
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] AuthError),
}

pub async fn list_registries(pool: &PgPool) -> Result<Vec<RegistryView>, sqlx::Error> {
    sqlx::query("SELECT id, host, username FROM registries ORDER BY host")
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| {
            Ok(RegistryView {
                id: r.try_get("id")?,
                host: r.try_get("host")?,
                username: r.try_get("username")?,
            })
        })
        .collect()
}

pub async fn remove_registry(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM registries WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected()
        == 1)
}

/// The login for a registry host, opened for use. `None` if the host is not registered or
/// needs no login.
pub async fn registry_login(
    pool: &PgPool,
    vault: &SecretBox,
    host: &str,
) -> Result<Option<(String, Secret)>, RegistryError> {
    let row: Option<(Uuid, Option<String>, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT id, username, password_enc FROM registries WHERE host = $1")
            .bind(host)
            .fetch_optional(pool)
            .await?;
    let Some((id, Some(user), Some(sealed))) = row else {
        return Ok(None);
    };
    let raw = vault.open(&sealed, &aad("registry", id))?;
    let pass = String::from_utf8(raw).map_err(|_| AuthError::Crypto)?;
    Ok(Some((user, Secret::new(pass))))
}

// ---- build settings --------------------------------------------------------

#[derive(Debug, Clone)]
pub struct BuildConfig {
    pub app_id: Uuid,
    pub repo_url: String,
    pub branch: String,
    pub builder_server_id: Option<Uuid>,
    pub hook_secret_enc: Vec<u8>,
    pub deploy_key_enc: Option<Vec<u8>>,
    pub checks: Vec<String>,
    pub check_timeout_secs: u32,
    pub migration_cmd: Option<String>,
    pub migration_db_image: String,
    pub auto_deploy: bool,
    /// Build context folder inside the repository. Empty: the repository root.
    pub context_dir: String,
    /// Dockerfile path inside the repository. Empty: `Dockerfile` in the context.
    pub dockerfile_path: String,
    pub fetch_submodules: bool,
    /// Commands for a build without a Dockerfile. Empty: the detected one.
    pub plan_install: String,
    pub plan_build: String,
    pub plan_start: String,
    /// The last plan detected for this app (`build_source::SourcePlan` as JSON), if any.
    pub detected_plan: Option<serde_json::Value>,
    /// `build` or `preview`, and the commit that was looked at. `None` for a plan saved
    /// before these were recorded.
    pub plan_source: Option<String>,
    pub plan_commit: Option<String>,
}

fn config_of(r: &PgRow) -> Result<BuildConfig, sqlx::Error> {
    let timeout: i32 = r.try_get("check_timeout_secs")?;
    let checks: serde_json::Value = r.try_get("checks")?;
    Ok(BuildConfig {
        app_id: r.try_get("app_id")?,
        repo_url: r.try_get("repo_url")?,
        branch: r.try_get("branch")?,
        builder_server_id: r.try_get("builder_server_id")?,
        hook_secret_enc: r.try_get("hook_secret_enc")?,
        deploy_key_enc: r.try_get("deploy_key_enc")?,
        checks: serde_json::from_value(checks).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        check_timeout_secs: u32::try_from(timeout).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        migration_cmd: r.try_get("migration_cmd")?,
        migration_db_image: r.try_get("migration_db_image")?,
        auto_deploy: r.try_get("auto_deploy")?,
        context_dir: r.try_get("context_dir")?,
        dockerfile_path: r.try_get("dockerfile_path")?,
        fetch_submodules: r.try_get("fetch_submodules")?,
        plan_install: r.try_get("plan_install")?,
        plan_build: r.try_get("plan_build")?,
        plan_start: r.try_get("plan_start")?,
        detected_plan: r.try_get("detected_plan")?,
        plan_source: r.try_get("plan_source")?,
        plan_commit: r.try_get("plan_commit")?,
    })
}

macro_rules! config_cols {
    () => {
        "app_id, repo_url, branch, builder_server_id, hook_secret_enc, deploy_key_enc, checks, \
         check_timeout_secs, migration_cmd, migration_db_image, auto_deploy, \
         context_dir, dockerfile_path, fetch_submodules, \
         plan_install, plan_build, plan_start, detected_plan, plan_source, plan_commit"
    };
}

pub async fn get_config(pool: &PgPool, app: Uuid) -> Result<Option<BuildConfig>, sqlx::Error> {
    sqlx::query(concat!(
        "SELECT ",
        config_cols!(),
        " FROM app_build_config WHERE app_id = $1"
    ))
    .bind(app)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(config_of)
    .transpose()
}

/// The settings of the app with this name. The webhook route has only the name.
pub async fn get_config_by_app_name(
    pool: &PgPool,
    name: &str,
) -> Result<Option<BuildConfig>, sqlx::Error> {
    sqlx::query(concat!(
        "SELECT ",
        config_cols!(),
        " FROM app_build_config c
         WHERE c.app_id = (SELECT id FROM apps WHERE name = $1)"
    ))
    .bind(name)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(config_of)
    .transpose()
}

pub enum KeyChange<'a> {
    Keep,
    Set(&'a [u8]),
    Clear,
}

pub struct ConfigInput<'a> {
    pub app: Uuid,
    pub repo_url: &'a str,
    pub branch: &'a str,
    pub builder: Option<Uuid>,
    /// `None` keeps the stored secret. A first save needs one.
    pub hook_secret: Option<&'a [u8]>,
    pub deploy_key: KeyChange<'a>,
    pub checks: &'a [String],
    pub check_timeout_secs: u32,
    pub migration_cmd: Option<&'a str>,
    pub migration_db_image: &'a str,
    pub auto_deploy: bool,
    pub context_dir: &'a str,
    pub dockerfile_path: &'a str,
    pub fetch_submodules: bool,
    pub plan_install: &'a str,
    pub plan_build: &'a str,
    pub plan_start: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Saved {
    Saved,
    /// The app does not exist, or the builder server does not.
    NoApp,
}

pub async fn save_config(pool: &PgPool, c: &ConfigInput<'_>) -> Result<Saved, sqlx::Error> {
    let (key, keep_key) = match c.deploy_key {
        KeyChange::Keep => (None, true),
        KeyChange::Set(k) => (Some(k), false),
        KeyChange::Clear => (None, false),
    };
    let checks = serde_json::to_value(c.checks).map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
    let r = sqlx::query(
        "INSERT INTO app_build_config AS t (app_id, repo_url, branch, builder_server_id, hook_secret_enc,
             deploy_key_enc, checks, check_timeout_secs, migration_cmd, migration_db_image, auto_deploy,
             context_dir, dockerfile_path, fetch_submodules, plan_install, plan_build, plan_start)
         SELECT a.id, $2, $3, $4, COALESCE($5, ''::bytea), $6, $7, $8, $9, $10, $11, $13, $14, $15,
             $16, $17, $18
         FROM apps a WHERE a.id = $1
         ON CONFLICT (app_id) DO UPDATE SET
             repo_url = EXCLUDED.repo_url, branch = EXCLUDED.branch,
             builder_server_id = EXCLUDED.builder_server_id,
             hook_secret_enc = CASE WHEN $5::bytea IS NULL THEN t.hook_secret_enc ELSE EXCLUDED.hook_secret_enc END,
             deploy_key_enc = CASE WHEN $12 THEN t.deploy_key_enc ELSE EXCLUDED.deploy_key_enc END,
             checks = EXCLUDED.checks, check_timeout_secs = EXCLUDED.check_timeout_secs,
             migration_cmd = EXCLUDED.migration_cmd, migration_db_image = EXCLUDED.migration_db_image,
             auto_deploy = EXCLUDED.auto_deploy, context_dir = EXCLUDED.context_dir,
             dockerfile_path = EXCLUDED.dockerfile_path,
             fetch_submodules = EXCLUDED.fetch_submodules,
             plan_install = EXCLUDED.plan_install, plan_build = EXCLUDED.plan_build,
             plan_start = EXCLUDED.plan_start,
             detected_plan = CASE WHEN t.repo_url IS DISTINCT FROM EXCLUDED.repo_url
                 OR t.branch IS DISTINCT FROM EXCLUDED.branch
                 OR t.context_dir IS DISTINCT FROM EXCLUDED.context_dir
                 OR t.dockerfile_path IS DISTINCT FROM EXCLUDED.dockerfile_path
                 OR t.fetch_submodules IS DISTINCT FROM EXCLUDED.fetch_submodules
                 THEN NULL ELSE t.detected_plan END,
             updated_at = now()",
    )
    .bind(c.app)
    .bind(c.repo_url)
    .bind(c.branch)
    .bind(c.builder)
    .bind(c.hook_secret)
    .bind(key)
    .bind(checks)
    .bind(i32::try_from(c.check_timeout_secs).unwrap_or(600))
    .bind(c.migration_cmd)
    .bind(c.migration_db_image)
    .bind(c.auto_deploy)
    .bind(keep_key)
    .bind(c.context_dir)
    .bind(c.dockerfile_path)
    .bind(c.fetch_submodules)
    .bind(c.plan_install)
    .bind(c.plan_build)
    .bind(c.plan_start)
    .execute(pool)
    .await;
    match r {
        Ok(done) if done.rows_affected() == 1 => Ok(Saved::Saved),
        Ok(_) => Ok(Saved::NoApp),
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_foreign_key_violation()) =>
        {
            Ok(Saved::NoApp)
        }
        Err(e) => Err(e),
    }
}

/// Numbers one look at a repository. Take it before reading the settings the look uses, and
/// pass it to [`set_detected_plan`].
pub async fn next_plan_look(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT nextval('build_plan_look')")
        .fetch_one(pool)
        .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanSource {
    Build,
    Preview,
}

/// One look at a repository that produced a plan.
pub struct PlanLook<'a> {
    pub number: i64,
    pub source: PlanSource,
    pub commit: Option<&'a str>,
    /// The settings the look used.
    pub config: &'a BuildConfig,
}

/// Saves the plan detected for an app (a `build_source::SourcePlan` as JSON), so the page can
/// show it. `false` when nothing was saved: the settings that decide what is inspected have
/// changed or are gone, or a later look already saved its plan.
pub async fn set_detected_plan(
    pool: &PgPool,
    look: &PlanLook<'_>,
    plan: &serde_json::Value,
) -> Result<bool, sqlx::Error> {
    let c = look.config;
    let done = sqlx::query(
        "UPDATE app_build_config
         SET detected_plan = $2, plan_source = $3, plan_commit = $4, plan_look = $5
         WHERE app_id = $1 AND repo_url = $6 AND branch = $7 AND context_dir = $8
             AND dockerfile_path = $9 AND fetch_submodules = $10
             AND (plan_look IS NULL OR plan_look < $5)",
    )
    .bind(c.app_id)
    .bind(plan)
    .bind(match look.source {
        PlanSource::Build => "build",
        PlanSource::Preview => "preview",
    })
    .bind(look.commit)
    .bind(look.number)
    .bind(&c.repo_url)
    .bind(&c.branch)
    .bind(&c.context_dir)
    .bind(&c.dockerfile_path)
    .bind(c.fetch_submodules)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() == 1)
}

// ---- builds ----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
}

impl BuildStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            BuildStatus::Queued => "queued",
            BuildStatus::Running => "running",
            BuildStatus::Succeeded => "succeeded",
            BuildStatus::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "queued" => Some(BuildStatus::Queued),
            "running" => Some(BuildStatus::Running),
            "succeeded" => Some(BuildStatus::Succeeded),
            "failed" => Some(BuildStatus::Failed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BuildRow {
    pub id: Uuid,
    pub app_id: Uuid,
    pub commit_sha: String,
    pub status: BuildStatus,
    pub source: String,
    pub requested_by: Option<Uuid>,
    pub image_digest: Option<String>,
    pub migration_result: Option<String>,
    pub deploy_result: Option<String>,
    pub error_code: Option<String>,
    pub logs: Option<String>,
    pub created_at: String,
}

fn build_of(r: &PgRow) -> Result<BuildRow, sqlx::Error> {
    let status: String = r.try_get("status")?;
    Ok(BuildRow {
        id: r.try_get("id")?,
        app_id: r.try_get("app_id")?,
        commit_sha: r.try_get("commit_sha")?,
        status: BuildStatus::parse(&status)
            .ok_or_else(|| sqlx::Error::Decode("unknown build status".into()))?,
        source: r.try_get("source")?,
        requested_by: r.try_get("requested_by")?,
        image_digest: r.try_get("image_digest")?,
        migration_result: r.try_get("migration_result")?,
        deploy_result: r.try_get("deploy_result")?,
        error_code: r.try_get("error_code")?,
        logs: r.try_get("logs")?,
        created_at: r.try_get("created")?,
    })
}

macro_rules! build_cols {
    () => {
        "id, app_id, commit_sha, status, source, requested_by, image_digest, migration_result, \
         deploy_result, error_code, logs, \
         to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created"
    };
}

#[derive(Debug, PartialEq, Eq)]
pub enum Enqueued {
    Queued(Uuid),
    /// The same delivery id was seen before: nothing new is queued.
    Replay(Uuid),
    /// The app already has the most queued builds it may have.
    Full,
}

/// Queues a build. The unique `(app_id, delivery_id)` makes a replayed delivery a no-op.
pub async fn enqueue(
    pool: &PgPool,
    app: Uuid,
    sha: &str,
    source: &str,
    delivery: &str,
    requested_by: Option<Uuid>,
) -> Result<Enqueued, sqlx::Error> {
    let id = Uuid::new_v4();
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO builds (id, app_id, commit_sha, status, source, delivery_id, requested_by)
         SELECT $1, $2, $3, 'queued', $4, $5, $6
         WHERE (SELECT count(*) FROM builds WHERE app_id = $2 AND status = 'queued') < $7
         ON CONFLICT (app_id, delivery_id) DO NOTHING RETURNING id",
    )
    .bind(id)
    .bind(app)
    .bind(sha)
    .bind(source)
    .bind(delivery)
    .bind(requested_by)
    .bind(MAX_QUEUED_PER_APP)
    .fetch_optional(pool)
    .await?;
    if let Some(id) = inserted {
        return Ok(Enqueued::Queued(id));
    }
    let prev: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM builds WHERE app_id = $1 AND delivery_id = $2")
            .bind(app)
            .bind(delivery)
            .fetch_optional(pool)
            .await?;
    Ok(prev.map_or(Enqueued::Full, Enqueued::Replay))
}

/// The error code of a queued build a person cancelled.
pub const CANCELLED: &str = "cancelled";
/// The error code of a queued build skipped because a newer push arrived.
pub const SUPERSEDED: &str = "superseded";

/// Ends a build that has not started. False when it is not this app's or no longer queued.
pub async fn cancel_queued(pool: &PgPool, app: Uuid, build: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE builds SET status = 'failed', error_code = $3, finished_at = now()
         WHERE id = $1 AND app_id = $2 AND status = 'queued'",
    )
    .bind(build)
    .bind(app)
    .bind(CANCELLED)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// Skips the webhook builds of `app` still queued from before build `newest`, and returns
/// them. Builds a person asked for stay.
pub async fn supersede_queued(
    pool: &PgPool,
    app: Uuid,
    newest: Uuid,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE builds SET status = 'failed', error_code = $3, finished_at = now()
         WHERE app_id = $1 AND status = 'queued' AND source = 'webhook' AND id <> $2
           AND created_at <= (SELECT created_at FROM builds WHERE id = $2)
         RETURNING id",
    )
    .bind(app)
    .bind(newest)
    .bind(SUPERSEDED)
    .fetch_all(pool)
    .await
}

/// Takes the oldest queued build whose app has none running and marks it running.
pub async fn claim_next(pool: &PgPool) -> Result<Option<BuildRow>, sqlx::Error> {
    let r = sqlx::query(concat!(
        "UPDATE builds SET status = 'running', started_at = now()
         WHERE id = (
             SELECT b.id FROM builds b
             WHERE b.status = 'queued'
               AND NOT EXISTS (SELECT 1 FROM builds r WHERE r.app_id = b.app_id AND r.status = 'running')
             ORDER BY b.created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
         RETURNING ", build_cols!()
    ))
    .fetch_optional(pool)
    .await;
    match r {
        Ok(row) => row.as_ref().map(build_of).transpose(),
        // Lost a race for the one running slot of an app: nothing to take this round.
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_unique_violation()) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

pub struct BuildFinish<'a> {
    pub id: Uuid,
    pub succeeded: bool,
    pub image_digest: Option<&'a str>,
    pub migration_result: Option<&'a str>,
    pub deploy_result: Option<&'a str>,
    pub error_code: Option<&'a str>,
    pub logs: Option<&'a str>,
}

/// False if the build was not running.
pub async fn finish(pool: &PgPool, f: &BuildFinish<'_>) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE builds SET status = $2, image_digest = $3, migration_result = $4,
                deploy_result = $5, error_code = $6, logs = $7, finished_at = now()
         WHERE id = $1 AND status = 'running'",
    )
    .bind(f.id)
    .bind(if f.succeeded { "succeeded" } else { "failed" })
    .bind(f.image_digest)
    .bind(f.migration_result)
    .bind(f.deploy_result)
    .bind(f.error_code)
    .bind(f.logs)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// Builds a stopped panel left running are failed, so they do not block the app for ever.
/// Queued builds stay queued: they are in the database and run after the restart.
pub async fn fail_interrupted(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE builds SET status = 'failed', error_code = 'interrupted', finished_at = now()
         WHERE status = 'running'",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

pub async fn list_builds(
    pool: &PgPool,
    app: Uuid,
    limit: i64,
) -> Result<Vec<BuildRow>, sqlx::Error> {
    sqlx::query(concat!(
        "SELECT ",
        build_cols!(),
        " FROM builds WHERE app_id = $1 ORDER BY created_at DESC LIMIT $2"
    ))
    .bind(app)
    .bind(limit)
    .fetch_all(pool)
    .await?
    .iter()
    .map(build_of)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> SecretBox {
        let key: Vec<u8> = [Uuid::new_v4(), Uuid::new_v4()]
            .iter()
            .flat_map(|u| u.as_bytes().to_vec())
            .collect();
        SecretBox::from_key_bytes(&key).unwrap()
    }

    #[test]
    fn secrets_roundtrip_hide_the_value_and_are_bound_to_their_owner() {
        let app = Uuid::new_v4();
        let v = vault();
        let sealed = seal_hook_secret(&v, app, "correct-horse-battery").unwrap();
        assert!(!sealed.windows(7).any(|w| w == b"correct"));
        assert_eq!(
            open_hook_secret(&v, app, &sealed).unwrap().expose(),
            "correct-horse-battery"
        );
        assert!(open_hook_secret(&v, Uuid::new_v4(), &sealed).is_err());
        // The two kinds of secret of one app cannot be swapped for each other.
        assert!(open_deploy_key(&v, app, &sealed).is_err());
    }
}
