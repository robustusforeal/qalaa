//! What a deploy cut off by a panel stop left on its server. `apps::fail_interrupted` marks
//! the rows; each is then settled here, and stays marked until that worked.

use std::collections::HashMap;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::deploy::AppName;
use crate::proxy::apply::{self as proxy_apply, ApplyError};
use crate::runtime::{Runtime, RuntimeError};

#[derive(Debug, Clone)]
pub struct Interrupted {
    pub deployment: Uuid,
    pub app: Uuid,
    pub app_name: String,
    pub server: Uuid,
    pub digest: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ReconcileError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("server: {0}")]
    Runtime(#[from] RuntimeError),
    #[error("proxy: {0}")]
    Proxy(#[from] ApplyError),
}

pub async fn pending(pool: &PgPool) -> Result<Vec<Interrupted>, sqlx::Error> {
    sqlx::query(
        "SELECT d.id, d.app_id, d.digest, a.name, a.server_id
         FROM deployments d JOIN apps a ON a.id = d.app_id
         WHERE d.reconcile ORDER BY d.created_at",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok(Interrupted {
            deployment: r.try_get("id")?,
            app: r.try_get("app_id")?,
            app_name: r.try_get("name")?,
            server: r.try_get("server_id")?,
            digest: r.try_get("digest")?,
        })
    })
    .collect()
}

/// If the deploy's container is the app's current one the switch had happened: the
/// deployment is recorded as the running version and the container it replaced is removed.
/// Otherwise the new container is an orphan and is removed. The caller holds the server's
/// proxy lock.
pub async fn settle<R: Runtime>(
    pool: &PgPool,
    rt: &R,
    row: &Interrupted,
) -> Result<(), ReconcileError> {
    let name = AppName::parse(&row.app_name)
        .map(|n| n.container_for(row.deployment))
        .map_err(|_| sqlx::Error::Decode("invalid stored app name".into()))?;
    let current: Option<String> =
        sqlx::query_scalar("SELECT current_container FROM apps WHERE id = $1")
            .bind(row.app)
            .fetch_one(pool)
            .await?;
    let leftover = if current.as_deref() == Some(name.as_str()) {
        let replaced: Option<String> = sqlx::query_scalar(
            "SELECT p.container FROM deployments p JOIN deployments d ON d.id = $2
             WHERE p.app_id = $1 AND p.status = 'succeeded' AND p.created_at < d.created_at
             ORDER BY p.created_at DESC LIMIT 1",
        )
        .bind(row.app)
        .bind(row.deployment)
        .fetch_optional(pool)
        .await?
        .flatten();
        let mut tx = pool.begin().await?;
        sqlx::query("UPDATE apps SET pinned_digest = $2 WHERE id = $1")
            .bind(row.app)
            .bind(&row.digest)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE deployments SET status = 'succeeded', container = $2,
                    error_code = NULL, error = NULL WHERE id = $1",
        )
        .bind(row.deployment)
        .bind(&name)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        replaced.filter(|c| *c != name)
    } else {
        Some(name)
    };
    if let Some(container) = leftover {
        // Routes first, so nothing still points at what is about to go.
        proxy_apply::apply(pool, rt, row.server, &HashMap::new()).await?;
        rt.remove(&container).await?;
    }
    sqlx::query("UPDATE deployments SET reconcile = false WHERE id = $1")
        .bind(row.deployment)
        .execute(pool)
        .await?;
    Ok(())
}
