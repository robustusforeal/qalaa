//! Generates a server's proxy config from the database, writes it to the server and only
//! calls it applied once the file read back from the server has the expected sha256.
//! The caller holds the per-server lock, so two applies never interleave.
//!
//! On a server set to an external proxy (Caddy or Traefik) the same versioned `routes.json`
//! stays the record that drift is checked against, and a second file derived from it is
//! written beside it and compared byte for byte.

use std::collections::HashMap;
use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;

use crate::digest::sha256_hex;
use crate::proxy::config::{CONFIG_PATH, ConfigError, Drift, LOADED_PATH, RouteConfig, drift};
use crate::proxy::external::{ReverseProxy, first_unsupported};
use crate::proxy::store::{self as store, ConfigRow};
use crate::runtime::{Runtime, RuntimeError};

#[derive(Debug, PartialEq, Eq)]
pub enum Applied {
    /// The routes did not change and the files on the server already matched.
    Unchanged(u64),
    /// A config was written and verified (a new version, or the same one rewritten
    /// after drift or a change of proxy mode).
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
    #[error("{0} has access rules that only the managed proxy can enforce")]
    Unsupported(String),
}

/// Write, read back, compare. The atomic rename in `write_file` means a failure leaves the
/// old file in place.
async fn write_verified<R: Runtime>(rt: &R, path: &str, text: &str) -> Result<(), ApplyError> {
    rt.write_file(path, text.as_bytes()).await?;
    let back = rt.read_file(path).await?;
    if drift(&sha256_hex(text), back.as_deref()) == Drift::InSync {
        Ok(())
    } else {
        Err(ApplyError::Mismatch)
    }
}

/// The file an external proxy reads, derived from `json` (a stored `routes.json`) and
/// rewritten only when it differs. True when it was written; false in `qalaa` mode or when
/// the file already had the right bytes.
async fn sync_derived<R: Runtime>(
    rt: &R,
    mode: ReverseProxy,
    entrypoint: &str,
    json: &str,
) -> Result<bool, ApplyError> {
    let Some(path) = mode.derived_path() else {
        return Ok(false);
    };
    let Some(text) = mode.render(&RouteConfig::parse(json)?, entrypoint) else {
        return Ok(false);
    };
    if rt.read_file(path).await?.as_deref() == Some(text.as_str()) {
        return Ok(false);
    }
    write_verified(rt, path, &text).await?;
    Ok(true)
}

/// `routes.json` and, for an external proxy, the file derived from it.
async fn write_all<R: Runtime>(
    rt: &R,
    mode: ReverseProxy,
    entrypoint: &str,
    json: &str,
) -> Result<(), ApplyError> {
    write_verified(rt, CONFIG_PATH, json).await?;
    sync_derived(rt, mode, entrypoint, json).await?;
    Ok(())
}

/// Best effort: put the last good files back so the proxy keeps its routes.
async fn restore<R: Runtime>(rt: &R, prev: &ConfigRow, mode: ReverseProxy, entrypoint: &str) {
    let _ = rt.write_file(CONFIG_PATH, prev.json.as_bytes()).await;
    if let Some(path) = mode.derived_path()
        && let Ok(cfg) = RouteConfig::parse(&prev.json)
        // The previous routes may carry rules an external proxy cannot enforce: leave that
        // file alone rather than put an unprotected copy of them in front of it.
        && first_unsupported(&cfg).is_none()
        && let Some(text) = mode.render(&cfg, entrypoint)
    {
        let _ = rt.write_file(path, text.as_bytes()).await;
    }
}

/// Puts the last applied routes back after an apply that failed or was cut off by a
/// timeout, and confirms it. `Ok` means the server does not route to anything newer, so
/// the container that was being switched to may be removed.
pub async fn restore_applied<R: Runtime>(
    pool: &PgPool,
    rt: &R,
    server: Uuid,
) -> Result<(), ApplyError> {
    let Some(p) = store::latest_applied(pool, server).await? else {
        // Nothing to go back to: only a server without a route file is known to be clean.
        return match rt.read_file(CONFIG_PATH).await? {
            None => Ok(()),
            Some(_) => Err(ApplyError::Mismatch),
        };
    };
    let on_server = rt.read_file(CONFIG_PATH).await?;
    if drift(&p.sha256, on_server.as_deref()) != Drift::InSync {
        write_verified(rt, CONFIG_PATH, &p.json).await?;
    }
    let (mode, entrypoint) = store::server_proxy_mode(pool, server).await?;
    // As in `restore`: never an unprotected copy in front of an external proxy.
    if first_unsupported(&RouteConfig::parse(&p.json)?).is_none() {
        sync_derived(rt, mode, &entrypoint, &p.json).await?;
    }
    Ok(())
}

/// Whether the running proxy took over the route file with this hash. A file on the server
/// is not proof: a proxy that cannot read it keeps its old routes and says so only in its
/// own log. A proxy from before rollouts never writes the answer at all.
pub async fn confirm_loaded<R: Runtime>(
    rt: &R,
    sha256: &str,
    attempts: u32,
    pause: Duration,
) -> Result<bool, RuntimeError> {
    for n in 0..attempts {
        if n > 0 {
            tokio::time::sleep(pause).await;
        }
        let loaded = rt.read_file(LOADED_PATH).await?;
        if loaded.is_some_and(|l| l.trim() == sha256) {
            return Ok(true);
        }
    }
    Ok(false)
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
    let (mode, entrypoint) = store::server_proxy_mode(pool, server).await?;
    // An external proxy cannot enforce the rules only qalaa-proxy knows, and serving the
    // host without them would silently open it up, so the apply is refused instead.
    if mode != ReverseProxy::Qalaa
        && let Some(host) = first_unsupported(&wanted)
    {
        return Err(ApplyError::Unsupported(host.to_owned()));
    }
    let prev = store::latest_applied(pool, server).await?;

    if let Some(p) = &prev
        && RouteConfig::parse(&p.json).is_ok_and(|c| c.same_routes(&wanted))
    {
        // Same routes: only repair the files if they drifted.
        let on_server = rt.read_file(CONFIG_PATH).await?;
        if drift(&p.sha256, on_server.as_deref()) == Drift::InSync {
            let wrote = sync_derived(rt, mode, &entrypoint, &p.json).await?;
            return Ok(if wrote {
                Applied::Written(p.version)
            } else {
                Applied::Unchanged(p.version)
            });
        }
        write_verified(rt, CONFIG_PATH, &p.json).await?;
        sync_derived(rt, mode, &entrypoint, &p.json).await?;
        return Ok(Applied::Written(p.version));
    }
    if prev.is_none() && entries.is_empty() && mode == ReverseProxy::Qalaa {
        // Nothing routed and nothing ever written: leave the server alone. An external proxy
        // gets an empty file anyway, so the line the operator imports never points at nothing.
        return Ok(Applied::Unchanged(0));
    }

    let version = store::max_version(pool, server).await? + 1;
    let cfg = RouteConfig::generate(version, &entries)?;
    let json = cfg.render();
    store::record_config(pool, server, version, &json, &sha256_hex(&json)).await?;
    if let Err(e) = write_all(rt, mode, &entrypoint, &json).await {
        if let Some(p) = &prev {
            restore(rt, p, mode, &entrypoint).await;
        }
        return Err(e);
    }
    store::mark_applied(pool, server, version).await?;
    Ok(Applied::Written(version))
}
