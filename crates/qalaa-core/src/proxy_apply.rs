//! Generates a server's proxy config from the database, writes it to the server and only
//! calls it applied once the file read back from the server has the expected sha256.
//! The caller holds the per-server lock, so two applies never interleave.

use std::collections::HashMap;

use sqlx::PgPool;
use uuid::Uuid;

use crate::proxy_config::{CONFIG_PATH, ConfigError, Drift, RouteConfig, drift, sha256_hex};
use crate::proxy_store as store;
use crate::runtime::{Runtime, RuntimeError};

#[derive(Debug, PartialEq, Eq)]
pub enum Applied {
    /// The routes did not change and the file on the server already matched.
    Unchanged(u64),
    /// A config was written and verified (a new version, or the same one rewritten
    /// after drift).
    Written(u64),
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("generated config is invalid: {0}")]
    Config(#[from] ConfigError),
    #[error("server: {0}")]
    Runtime(#[from] RuntimeError),
    #[error("the file on the server differs from what was written")]
    Mismatch,
}

/// Write, read back, compare. The atomic rename in `write_file` means a failure leaves the
/// old file in place.
async fn write_verified<R: Runtime>(rt: &R, json: &str) -> Result<(), ApplyError> {
    rt.write_file(CONFIG_PATH, json.as_bytes()).await?;
    let back = rt.read_file(CONFIG_PATH).await?;
    if drift(&sha256_hex(json), back.as_deref()) == Drift::InSync {
        Ok(())
    } else {
        Err(ApplyError::Mismatch)
    }
}

/// `overrides` maps an app to the container it is being switched to.
pub async fn apply<R: Runtime>(
    pool: &PgPool,
    rt: &R,
    server: Uuid,
    overrides: &HashMap<Uuid, String>,
) -> Result<Applied, ApplyError> {
    let entries = store::server_routes(pool, server, overrides).await?;
    let wanted = RouteConfig::generate(1, &entries)?;
    let prev = store::latest_applied(pool, server).await?;

    if let Some(p) = &prev
        && RouteConfig::parse(&p.json).is_ok_and(|c| c.same_routes(&wanted))
    {
        // Same routes: only repair the file if it drifted.
        let on_server = rt.read_file(CONFIG_PATH).await?;
        if drift(&p.sha256, on_server.as_deref()) == Drift::InSync {
            return Ok(Applied::Unchanged(p.version));
        }
        write_verified(rt, &p.json).await?;
        return Ok(Applied::Written(p.version));
    }
    if prev.is_none() && entries.is_empty() {
        // Nothing routed and nothing ever written: leave the server alone.
        return Ok(Applied::Unchanged(0));
    }

    let version = store::max_version(pool, server).await? + 1;
    let cfg = RouteConfig::generate(version, &entries)?;
    let json = cfg.render();
    store::record_config(pool, server, version, &json, &sha256_hex(&json)).await?;
    if let Err(e) = write_verified(rt, &json).await {
        if let Some(p) = &prev {
            // Best effort: put the last good file back so the proxy keeps its routes.
            let _ = rt.write_file(CONFIG_PATH, p.json.as_bytes()).await;
        }
        return Err(e);
    }
    store::mark_applied(pool, server, version).await?;
    Ok(Applied::Written(version))
}
