//! Persistence for the named volumes of an app. Placeholders only. A change takes the
//! app row lock first, so two requests cannot both pass the count and overlap checks.

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::volumes::{MAX_PER_APP, Mount, docker_name, paths_overlap};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeRow {
    pub name: String,
    pub path: String,
    /// `qalaa-<app>-<name>`
    pub volume: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AddOutcome {
    Added,
    /// The app already has a volume of this name or path, or another app owns this volume.
    Taken,
    /// The path sits inside, or above, another mount of the app.
    Overlap,
    /// The app is at `MAX_PER_APP`.
    Limit,
    NoApp,
}

pub async fn list(pool: &PgPool, app: Uuid) -> Result<Vec<VolumeRow>, sqlx::Error> {
    sqlx::query("SELECT name, mount_path, volume FROM app_volumes WHERE app_id = $1 ORDER BY name")
        .bind(app)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| {
            Ok(VolumeRow {
                name: r.try_get("name")?,
                path: r.try_get("mount_path")?,
                volume: r.try_get("volume")?,
            })
        })
        .collect()
}

/// True when the `apps` row is the backing row of a managed database.
pub async fn is_database(pool: &PgPool, app: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM managed_databases WHERE app_id = $1)")
        .bind(app)
        .fetch_one(pool)
        .await
}

/// The mounts a deploy of this app gets.
pub async fn mounts(pool: &PgPool, app: Uuid) -> Result<Vec<Mount>, sqlx::Error> {
    Ok(list(pool, app)
        .await?
        .into_iter()
        .map(|v| Mount {
            volume: v.volume,
            path: v.path,
        })
        .collect())
}

/// `name` and `path` must already be validated by `crate::volumes`.
pub async fn add(
    pool: &PgPool,
    app: Uuid,
    name: &str,
    path: &str,
) -> Result<AddOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // A managed database's backing row is not an app: it has its own volume and delete flow.
    let Some(row) = sqlx::query(
        "SELECT name FROM apps WHERE id = $1
         AND NOT EXISTS (SELECT 1 FROM managed_databases WHERE app_id = $1) FOR UPDATE",
    )
    .bind(app)
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(AddOutcome::NoApp);
    };
    let app_name: String = row.try_get("name")?;
    let paths: Vec<String> =
        sqlx::query_scalar("SELECT mount_path FROM app_volumes WHERE app_id = $1")
            .bind(app)
            .fetch_all(&mut *tx)
            .await?;
    if paths.len() >= MAX_PER_APP {
        return Ok(AddOutcome::Limit);
    }
    if paths.iter().any(|p| p == path) {
        return Ok(AddOutcome::Taken);
    }
    if paths.iter().any(|p| paths_overlap(p, path)) {
        return Ok(AddOutcome::Overlap);
    }
    let volume = docker_name(&app_name, name);
    // Managed databases own every `qalaa-db-*` volume (see `database::volume_name`).
    if volume.starts_with("qalaa-db-") {
        return Ok(AddOutcome::Taken);
    }
    let inserted = sqlx::query(
        "INSERT INTO app_volumes (volume, app_id, name, mount_path) VALUES ($1, $2, $3, $4)",
    )
    .bind(volume)
    .bind(app)
    .bind(name)
    .bind(path)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {
            tx.commit().await?;
            Ok(AddOutcome::Added)
        }
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_unique_violation()) =>
        {
            Ok(AddOutcome::Taken)
        }
        Err(e) => Err(e),
    }
}

/// Forgets the mount. The data on the server is not touched. False when there was none.
pub async fn remove(pool: &PgPool, app: Uuid, name: &str) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("DELETE FROM app_volumes WHERE app_id = $1 AND name = $2")
            .bind(app)
            .bind(name)
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}

/// Held while an app is removed from its server and then from the panel, so no preview of
/// it can be created in between (`previews::create` takes the shared side). Released when
/// the returned transaction is dropped.
pub async fn lock_for_delete(
    pool: &PgPool,
    app: Uuid,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
        .bind(app)
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Deletes the app row (its volume rows and everything else follow by cascade). False when
/// the app is gone, a deploy is pending or running, or the serving container is not
/// `container` any more (a deploy finished while the server was being cleaned): the caller
/// must then not report the app as deleted.
pub async fn delete_app(
    db: impl sqlx::PgExecutor<'_>,
    app: Uuid,
    container: Option<&str>,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "DELETE FROM apps WHERE id = $1 AND current_container IS NOT DISTINCT FROM $2
         AND NOT EXISTS (SELECT 1 FROM managed_databases WHERE app_id = $1)
         AND NOT EXISTS (SELECT 1 FROM app_previews WHERE parent_app_id = $1)
         AND NOT EXISTS (SELECT 1 FROM deployments
                         WHERE app_id = $1 AND status IN ('pending', 'running'))",
    )
    .bind(app)
    .bind(container)
    .execute(db)
    .await?
    .rows_affected()
        == 1)
}
