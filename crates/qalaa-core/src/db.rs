use std::time::Duration;

use sqlx::{Connection, PgConnection, PgPool, Row, postgres::PgPoolOptions};

use crate::secret::{Secret, SecretError};
use crate::server::ServerView;

pub async fn connect(url: &Secret) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(5)
        .connect(url.expose())
        .await
}

/// The advisory lock of the one process that may change a database: a running panel or a key
/// rotation. Advisory locks are per database, so panels on other databases do not meet.
const INSTANCE_LOCK: i64 = 0x7161_6c61_6121;

/// Takes the instance lock on a connection of its own, which holds it until it is dropped or
/// the process ends. `None` when another process has it. Tries for a few seconds, so that a
/// restart whose old process is still closing does not fail.
// shortcut: a Postgres restart drops the lock and nothing takes it again; re-check it
// periodically if two panels on one database ever has to be prevented beyond startup.
pub async fn lock_instance(url: &Secret) -> Result<Option<PgConnection>, sqlx::Error> {
    let mut conn = PgConnection::connect(url.expose()).await?;
    for attempt in 0..10 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let got: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(INSTANCE_LOCK)
            .fetch_one(&mut conn)
            .await?;
        if got {
            return Ok(Some(conn));
        }
    }
    Ok(None)
}

pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("./migrations").run(pool).await
}

/// Brings the schema up to date. With `QALAA_MIGRATE_DATABASE_URL` (or its `_FILE`) set, that
/// separate credential runs the migrations and `pool` can be a role without schema rights
/// (docs/sql/restricted-role.sql). Without it, `pool` migrates.
pub async fn migrate_at_start(pool: &PgPool) -> Result<(), Box<dyn std::error::Error>> {
    match Secret::load("QALAA_MIGRATE_DATABASE_URL") {
        Ok(url) => {
            let owner = connect(&url).await?;
            migrate(&owner).await?;
            owner.close().await;
        }
        Err(SecretError::Missing(_)) => migrate(pool).await?,
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

pub async fn list_servers(pool: &PgPool) -> Result<Vec<ServerView>, sqlx::Error> {
    let rows = sqlx::query("SELECT id, name, host, port FROM servers ORDER BY name")
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|r| {
            let port: i32 = r.try_get("port")?;
            Ok(ServerView {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
                host: r.try_get("host")?,
                port: u16::try_from(port).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
            })
        })
        .collect()
}
