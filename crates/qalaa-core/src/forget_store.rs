//! Forgetting a server that is gone for good (issue #326): its apps, databases, stacks and
//! the server leave the panel. Nothing is asked of the server.

use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// What the panel knows is on the server, and so what may be left behind.
#[derive(Debug, sqlx::FromRow)]
pub struct Left {
    pub id: Uuid,
    pub name: String,
    pub is_db: bool,
    pub is_stack: bool,
    pub volumes: Vec<String>,
    pub domains: Vec<String>,
}

pub async fn left_behind(pool: &PgPool, server: Uuid) -> Result<Vec<Left>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.id, a.name,
                EXISTS (SELECT 1 FROM managed_databases m WHERE m.app_id = a.id) AS is_db,
                EXISTS (SELECT 1 FROM app_stacks k WHERE k.app_id = a.id) AS is_stack,
                ARRAY(SELECT v.volume FROM app_volumes v WHERE v.app_id = a.id
                       ORDER BY v.volume) AS volumes,
                ARRAY(SELECT d.hostname FROM domains d WHERE d.app_id = a.id
                       ORDER BY d.hostname) AS domains
           FROM apps a WHERE a.server_id = $1 ORDER BY a.name",
    )
    .bind(server)
    .fetch_all(pool)
    .await
}

/// A recovery from or to the server is still working on its apps.
pub async fn recovering(db: &mut PgConnection, server: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM recoveries
                         WHERE status = 'running' AND $1 IN (from_server_id, to_server_id))",
    )
    .bind(server)
    .fetch_one(db)
    .await
}

/// Removes the server and every app on it. With `keep_backups`, the finished backups'
/// records stay. Run it in a transaction. False when there is no such server.
pub async fn forget_server(
    db: &mut PgConnection,
    server: Uuid,
    keep_backups: bool,
) -> Result<bool, sqlx::Error> {
    // Holds off an app being added to the server while its apps go.
    let found: Option<Uuid> = sqlx::query_scalar("SELECT id FROM servers WHERE id = $1 FOR UPDATE")
        .bind(server)
        .fetch_optional(&mut *db)
        .await?;
    if found.is_none() {
        return Ok(false);
    }
    if keep_backups {
        let apps: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM apps WHERE server_id = $1")
            .bind(server)
            .fetch_all(&mut *db)
            .await?;
        for app in apps {
            crate::backup::records::keep_records(&mut *db, app).await?;
        }
    }
    sqlx::query("DELETE FROM apps WHERE server_id = $1")
        .bind(server)
        .execute(&mut *db)
        .await?;
    crate::store::remove_server(&mut *db, server).await
}
