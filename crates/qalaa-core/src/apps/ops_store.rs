//! Per-app resource limits (read at deploy time) and maintenance mode (read when the
//! proxy config is generated). Values are validated by the caller before they get here.

use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Empty text means no limit.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Limits {
    pub memory: String,
    pub cpus: String,
}

pub async fn get_limits(pool: &PgPool, app: Uuid) -> Result<Option<Limits>, sqlx::Error> {
    sqlx::query("SELECT memory_limit, cpu_limit FROM apps WHERE id = $1")
        .bind(app)
        .fetch_optional(pool)
        .await?
        .map(|r| {
            Ok(Limits {
                memory: r.try_get("memory_limit")?,
                cpus: r.try_get("cpu_limit")?,
            })
        })
        .transpose()
}

/// False when the app does not exist.
pub async fn set_limits(pool: &PgPool, app: Uuid, l: &Limits) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("UPDATE apps SET memory_limit = $2, cpu_limit = $3 WHERE id = $1")
            .bind(app)
            .bind(&l.memory)
            .bind(&l.cpus)
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MaintenanceRow {
    pub on: bool,
    pub message: String,
    /// One address or range per line, as stored.
    pub allow: String,
}

pub async fn get_maintenance(
    pool: &PgPool,
    app: Uuid,
) -> Result<Option<MaintenanceRow>, sqlx::Error> {
    sqlx::query(
        "SELECT maintenance, maintenance_message, maintenance_allow FROM apps WHERE id = $1",
    )
    .bind(app)
    .fetch_optional(pool)
    .await?
    .map(|r| {
        Ok(MaintenanceRow {
            on: r.try_get("maintenance")?,
            message: r.try_get("maintenance_message")?,
            allow: r.try_get("maintenance_allow")?,
        })
    })
    .transpose()
}

/// False when the app does not exist.
pub async fn set_maintenance(
    pool: &PgPool,
    app: Uuid,
    m: &MaintenanceRow,
) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE apps SET maintenance = $2, maintenance_message = $3, maintenance_allow = $4
         WHERE id = $1",
    )
    .bind(app)
    .bind(m.on)
    .bind(&m.message)
    .bind(&m.allow)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}
