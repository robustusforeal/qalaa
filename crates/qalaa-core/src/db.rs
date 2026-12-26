use std::time::Duration;

use sqlx::{Connection, PgConnection, PgPool, Row, postgres::PgPoolOptions};

use crate::secret::{Secret, SecretError};
use crate::server::ServerView;

const POOL_SIZE_VAR: &str = "QALAA_DB_POOL_SIZE";
const DEFAULT_POOL_SIZE: u32 = 5;
const POOL_SIZE_BOUNDS: (u32, u32) = (2, 50);
/// How long a request waits for a free connection before it fails.
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest one statement may run. Migrations lift it.
const STATEMENT_TIMEOUT: &str = "SET statement_timeout = '60s'";
/// How often a full pool is looked for.
const POOL_WATCH: Duration = Duration::from_secs(5);

/// The value of `QALAA_DB_POOL_SIZE`. Unset or blank gives the default.
fn pool_size(value: Option<&str>) -> Result<u32, String> {
    let (min, max) = POOL_SIZE_BOUNDS;
    match value.map(str::trim) {
        None | Some("") => Ok(DEFAULT_POOL_SIZE),
        Some(v) => v
            .parse()
            .ok()
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| format!("{POOL_SIZE_VAR} must be a whole number from {min} to {max}")),
    }
}

pub async fn connect(url: &Secret) -> Result<PgPool, sqlx::Error> {
    let size = pool_size(std::env::var(POOL_SIZE_VAR).ok().as_deref())
        .map_err(|e| sqlx::Error::Configuration(e.into()))?;
    let pool = PgPoolOptions::new()
        .max_connections(size)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query(STATEMENT_TIMEOUT).execute(conn).await?;
                Ok(())
            })
        })
        .connect(url.expose())
        .await?;
    tokio::spawn(watch_pool(pool.clone()));
    Ok(pool)
}

/// Warns while every connection stays in use. A request that gives up waiting returns an
/// error to its caller only, so this is what puts exhaustion in the log.
async fn watch_pool(pool: PgPool) {
    let mut full = false;
    while !pool.is_closed() {
        tokio::time::sleep(POOL_WATCH).await;
        let now = pool.size() >= pool.options().get_max_connections() && pool.num_idle() == 0;
        if now && full {
            tracing::warn!(
                "all {} database connections are in use; raise {POOL_SIZE_VAR} if this repeats",
                pool.size()
            );
        }
        full = now;
    }
}

/// The advisory lock of the one process that may change a database: a running panel or a key
/// rotation. Advisory locks are per database, so panels on other databases do not meet.
const INSTANCE_LOCK: i64 = 0x7161_6c61_6121;
/// How often a held lock is checked, and how long one check may take.
pub const LOCK_CHECK: Duration = Duration::from_secs(10);

/// Takes the instance lock on a connection of its own, which holds it until it is dropped or
/// the process ends. `None` when another process has it. Tries for a few seconds, so that a
/// restart whose old process is still closing does not fail.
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

/// Watches the connection that holds the instance lock and takes the lock again when the
/// connection is lost (a Postgres restart, a cut network). Waits as long as Postgres is
/// away. Returns only when another process holds the lock: the caller must then stop.
#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
pub async fn hold_instance_lock(url: &Secret, mut conn: PgConnection, every: Duration) {
    let mut session = session_of(&mut conn).await;
    loop {
        tokio::time::sleep(every).await;
        let alive = tokio::time::timeout(LOCK_CHECK, conn.ping()).await;
        if matches!(alive, Ok(Ok(()))) {
            continue;
        }
        tracing::warn!("the connection that holds the instance lock is gone; taking it again");
        conn = loop {
            // A cut network can leave our own old session alive and still holding the lock.
            if let Some(old) = &session
                && let Err(e) = end_session(url, old).await
            {
                tracing::warn!("the old lock session was not ended: {e}");
            }
            match tokio::time::timeout(LOCK_CHECK, lock_instance(url)).await {
                Ok(Ok(Some(conn))) => break conn,
                Ok(Ok(None)) => return,
                Ok(Err(e)) => tracing::warn!("instance lock not taken yet: {e}"),
                Err(_) => tracing::warn!("instance lock not taken yet: the database is silent"),
            }
            tokio::time::sleep(every).await;
        };
        session = session_of(&mut conn).await;
        tracing::info!("the instance lock is held again");
    }
}

/// Backend pid and start time, which together name one session even after pids are reused.
async fn session_of(conn: &mut PgConnection) -> Option<(i32, String)> {
    sqlx::query_as(
        "SELECT pid, backend_start::text FROM pg_stat_activity WHERE pid = pg_backend_pid()",
    )
    .fetch_one(conn)
    .await
    .ok()
}

async fn end_session(url: &Secret, (pid, started): &(i32, String)) -> Result<(), sqlx::Error> {
    let mut conn = PgConnection::connect(url.expose()).await?;
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
          WHERE pid = $1 AND backend_start::text = $2",
    )
    .bind(pid)
    .bind(started)
    .execute(&mut conn)
    .await?;
    conn.close().await
}

pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    // A connection of its own, closed afterwards: a long migration is not cut off.
    let mut conn = pool.acquire().await?.detach();
    sqlx::query("SET statement_timeout = 0")
        .execute(&mut conn)
        .await?;
    sqlx::migrate!("./migrations").run(&mut conn).await?;
    conn.close().await?;
    Ok(())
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

/// The pool of the database tests: `QALAA_TEST_DATABASE_URL`, connected and migrated.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::expect_used)]
pub async fn test_pool() -> PgPool {
    let url =
        std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL must be set");
    let pool = connect(&Secret::new(url)).await.expect("connect");
    migrate(&pool).await.expect("migrate");
    pool
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pool_size_has_a_default_and_bounds() {
        assert_eq!(pool_size(None), Ok(DEFAULT_POOL_SIZE));
        assert_eq!(pool_size(Some(" ")), Ok(DEFAULT_POOL_SIZE));
        assert_eq!(pool_size(Some("20")), Ok(20));
        for bad in ["1", "51", "-3", "ten"] {
            assert!(pool_size(Some(bad)).is_err(), "{bad}");
        }
    }
}
