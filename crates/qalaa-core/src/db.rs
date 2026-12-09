use sqlx::{PgPool, Row, postgres::PgPoolOptions};

use crate::secret::Secret;
use crate::server::ServerView;

pub async fn connect(url: &Secret) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(5)
        .connect(url.expose())
        .await
}

pub async fn migrate(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("./migrations").run(pool).await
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
