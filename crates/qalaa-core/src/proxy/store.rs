//! Persistence for domains and the versioned proxy config. All queries use placeholders.

use std::collections::HashMap;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::proxy::config::{
    Access, BasicAuth, Canary, Maintenance, RateLimit, RouteEntry, Upstream, parse_cidr_list,
};
use crate::proxy::external::{DEFAULT_ENTRYPOINT, ReverseProxy};

#[derive(Debug, Clone)]
pub struct DomainRow {
    pub id: Uuid,
    pub hostname: String,
    pub verified: bool,
    pub basic_auth_user: Option<String>,
    /// One address or range per line, as stored. Empty = open to everyone.
    pub ip_allow: String,
    /// Requests per second per client address and the burst; both set or both None.
    pub rate: Option<(i32, i32)>,
    /// One address or range per line, answered 403. Empty = nobody is blocked.
    pub ip_block: String,
    /// HSTS max age in seconds; None = no header.
    pub hsts: Option<u32>,
    /// The domain of the same app this one answers 301 to.
    pub redirect_to: Option<Uuid>,
}

const DOMAIN_COLUMNS: &str = "id, hostname, verified, basic_auth_user, ip_allow, rate_rps, rate_burst, ip_block, hsts_max_age, redirect_to";

#[derive(Debug, PartialEq, Eq)]
pub enum AddDomain {
    Added,
    /// The hostname already belongs to an app (this one or another).
    Duplicate,
}

/// Inserts an unverified domain. The UNIQUE constraint decides a race, not a prior SELECT.
pub async fn add_domain(
    pool: &PgPool,
    id: Uuid,
    app: Uuid,
    hostname: &str,
) -> Result<AddDomain, sqlx::Error> {
    let n = sqlx::query(
        "INSERT INTO domains (id, app_id, hostname) VALUES ($1, $2, $3)
         ON CONFLICT (hostname) DO NOTHING",
    )
    .bind(id)
    .bind(app)
    .bind(hostname)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(if n == 1 {
        AddDomain::Added
    } else {
        AddDomain::Duplicate
    })
}

/// Removes a domain only if it belongs to `app`. Removing twice is a no-op.
pub async fn remove_domain(pool: &PgPool, app: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("DELETE FROM domains WHERE id = $1 AND app_id = $2")
            .bind(id)
            .bind(app)
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}

pub async fn set_verified(pool: &PgPool, app: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE domains SET verified = true, verified_at = COALESCE(verified_at, now())
         WHERE id = $1 AND app_id = $2",
    )
    .bind(id)
    .bind(app)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// A domain still waiting for its DNS, with the server it must point to.
pub struct Unverified {
    pub id: Uuid,
    pub app_id: Uuid,
    pub hostname: String,
    pub server_id: Uuid,
}

/// Unverified domains added less than `max_age_secs` ago.
pub async fn list_unverified(
    pool: &PgPool,
    max_age_secs: i64,
) -> Result<Vec<Unverified>, sqlx::Error> {
    sqlx::query(
        "SELECT d.id, d.app_id, d.hostname, a.server_id FROM domains d
         JOIN apps a ON a.id = d.app_id
         WHERE NOT d.verified AND d.created_at > now() - make_interval(secs => $1::double precision)",
    )
    .bind(max_age_secs)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok(Unverified {
            id: r.try_get("id")?,
            app_id: r.try_get("app_id")?,
            hostname: r.try_get("hostname")?,
            server_id: r.try_get("server_id")?,
        })
    })
    .collect()
}

pub async fn get_domain(
    pool: &PgPool,
    app: Uuid,
    id: Uuid,
) -> Result<Option<DomainRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {DOMAIN_COLUMNS} FROM domains WHERE id = $1 AND app_id = $2"
    )))
    .bind(id)
    .bind(app)
    .fetch_optional(pool)
    .await?
    .map(|r| domain_of(&r))
    .transpose()
}

pub async fn list_domains(pool: &PgPool, app: Uuid) -> Result<Vec<DomainRow>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {DOMAIN_COLUMNS} FROM domains WHERE app_id = $1 ORDER BY hostname"
    )))
    .bind(app)
    .fetch_all(pool)
    .await?
    .iter()
    .map(domain_of)
    .collect()
}

fn domain_of(r: &sqlx::postgres::PgRow) -> Result<DomainRow, sqlx::Error> {
    Ok(DomainRow {
        id: r.try_get("id")?,
        hostname: r.try_get("hostname")?,
        verified: r.try_get("verified")?,
        basic_auth_user: r.try_get("basic_auth_user")?,
        ip_allow: r.try_get("ip_allow")?,
        rate: r
            .try_get::<Option<i32>, _>("rate_rps")?
            .zip(r.try_get::<Option<i32>, _>("rate_burst")?),
        ip_block: r.try_get("ip_block")?,
        hsts: hsts_of(r)?,
        redirect_to: r.try_get("redirect_to")?,
    })
}

fn hsts_of(r: &sqlx::postgres::PgRow) -> Result<Option<u32>, sqlx::Error> {
    r.try_get::<Option<i32>, _>("hsts_max_age")?
        .map(|n| u32::try_from(n).map_err(|e| sqlx::Error::Decode(Box::new(e))))
        .transpose()
}

#[derive(Debug, PartialEq, Eq)]
pub enum SetEdge {
    Done,
    /// No such domain in this app.
    NotFound,
    /// The redirect target is not a verified domain of the same app, redirects itself, or
    /// this domain is already the target of another redirect.
    Refused,
}

/// Sets the HSTS age and the redirect target of a domain of `app`. The app row is locked
/// first, so two requests cannot each pass the loop check and together form a loop.
pub async fn set_edge(
    pool: &PgPool,
    app: Uuid,
    id: Uuid,
    hsts: Option<u32>,
    redirect_to: Option<Uuid>,
) -> Result<SetEdge, sqlx::Error> {
    let hsts = hsts
        .map(|n| i32::try_from(n).map_err(|e| sqlx::Error::Decode(Box::new(e))))
        .transpose()?;
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM apps WHERE id = $1 FOR UPDATE")
        .bind(app)
        .fetch_optional(&mut *tx)
        .await?;
    let found = sqlx::query("SELECT 1 FROM domains WHERE id = $1 AND app_id = $2")
        .bind(id)
        .bind(app)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();
    if !found {
        return Ok(SetEdge::NotFound);
    }
    let n = sqlx::query(
        "UPDATE domains d SET hsts_max_age = $3, redirect_to = $4
         WHERE d.id = $1 AND d.app_id = $2
           AND ($4::uuid IS NULL OR (
                EXISTS (SELECT 1 FROM domains t WHERE t.id = $4 AND t.app_id = $2
                        AND t.verified AND t.redirect_to IS NULL AND t.id <> d.id)
                AND NOT EXISTS (SELECT 1 FROM domains o WHERE o.redirect_to = d.id)))",
    )
    .bind(id)
    .bind(app)
    .bind(hsts)
    .bind(redirect_to)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n != 1 {
        return Ok(SetEdge::Refused);
    }
    tx.commit().await?;
    Ok(SetEdge::Done)
}

/// How to change the basic auth of a domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthChange {
    Keep,
    Remove,
    /// A new user and the Argon2 hash of the new password.
    Set {
        user: String,
        hash: String,
    },
}

/// Updates the access rules of a domain of `app`. False if the domain is not found.
pub async fn set_access(
    pool: &PgPool,
    app: Uuid,
    id: Uuid,
    ip_allow: &str,
    auth: &AuthChange,
) -> Result<bool, sqlx::Error> {
    let (change, user, hash) = match auth {
        AuthChange::Keep => (false, None, None),
        AuthChange::Remove => (true, None, None),
        AuthChange::Set { user, hash } => (true, Some(user.as_str()), Some(hash.as_str())),
    };
    Ok(sqlx::query(
        "UPDATE domains SET ip_allow = $3,
             basic_auth_user = CASE WHEN $4 THEN $5 ELSE basic_auth_user END,
             basic_auth_hash = CASE WHEN $4 THEN $6 ELSE basic_auth_hash END
         WHERE id = $1 AND app_id = $2",
    )
    .bind(id)
    .bind(app)
    .bind(ip_allow)
    .bind(change)
    .bind(user)
    .bind(hash)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// Updates the rate limit and the block list of a domain of `app`. False if the domain is
/// not found. `block` is the validated list text, one range per line.
pub async fn set_limits(
    pool: &PgPool,
    app: Uuid,
    id: Uuid,
    rate: Option<RateLimit>,
    block: &str,
) -> Result<bool, sqlx::Error> {
    let to_i32 = |n: u32| i32::try_from(n).map_err(|e| sqlx::Error::Decode(Box::new(e)));
    let rps = rate.map(|r| to_i32(r.rps)).transpose()?;
    let burst = rate.map(|r| to_i32(r.burst)).transpose()?;
    Ok(sqlx::query(
        "UPDATE domains SET rate_rps = $3, rate_burst = $4, ip_block = $5
         WHERE id = $1 AND app_id = $2",
    )
    .bind(id)
    .bind(app)
    .bind(rps)
    .bind(burst)
    .bind(block)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// The routes of every verified domain on `server`. An app is routed to its current
/// container, or to the one in `overrides` (the container a deploy is switching to).
/// An app with neither is left out: there is nothing to route to yet.
pub async fn server_routes(
    pool: &PgPool,
    server: Uuid,
    overrides: &HashMap<Uuid, String>,
) -> Result<Vec<RouteEntry>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT a.id AS app_id, a.internal_port, a.current_container, d.hostname,
                d.basic_auth_user, d.basic_auth_hash, d.ip_allow,
                d.rate_rps, d.rate_burst, d.ip_block,
                a.maintenance, a.maintenance_message, a.maintenance_allow,
                d.hsts_max_age, rd.hostname AS redirect_host,
                a.name AS app_name, sr.service AS stack_service, sr.port AS stack_port,
                k.serving AS stack_serving,
                ro.container AS canary, ro.percent AS canary_percent, ro.sticky AS canary_sticky
         FROM domains d JOIN apps a ON a.id = d.app_id
              LEFT JOIN domains rd ON rd.id = d.redirect_to AND rd.verified
              LEFT JOIN stack_routes sr ON sr.domain_id = d.id
              LEFT JOIN app_stacks k ON k.app_id = a.id
              LEFT JOIN rollouts ro ON ro.app_id = a.id
         WHERE a.server_id = $1 AND d.verified ORDER BY d.hostname",
    )
    .bind(server)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let app: Uuid = r.try_get("app_id")?;
        let stack_service: Option<String> = r.try_get("stack_service")?;
        let (container, port): (String, i32) = if let Some(service) = stack_service {
            // A domain of a stack goes to one of its services, by the container name the
            // panel gave it, and only while the stack's containers are serving.
            if r.try_get::<Option<bool>, _>("stack_serving")? != Some(true) {
                continue;
            }
            let name: String = r.try_get("app_name")?;
            (
                crate::stack::container_name(&name, &service),
                r.try_get("stack_port")?,
            )
        } else {
            let current: Option<String> = r.try_get("current_container")?;
            let Some(container) = overrides.get(&app).cloned().or(current) else {
                continue;
            };
            (container, r.try_get("internal_port")?)
        };
        let port = u16::try_from(port).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
        let mut access = access_of(r)?;
        access.canary = canary_of(r, port)?;
        out.push(RouteEntry {
            host: r.try_get("hostname")?,
            container,
            port,
            access,
        });
    }
    drop_dangling_redirects(&mut out);
    Ok(out)
}

fn canary_of(r: &sqlx::postgres::PgRow, port: u16) -> Result<Option<Canary>, sqlx::Error> {
    let Some(container) = r.try_get::<Option<String>, _>("canary")? else {
        return Ok(None);
    };
    let percent: i16 = r.try_get("canary_percent")?;
    Ok(Some(Canary {
        upstream: Upstream::new(&container, port).map_err(|e| sqlx::Error::Decode(e.into()))?,
        percent: u8::try_from(percent).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        sticky: r.try_get("canary_sticky")?,
    }))
}

/// A redirect whose target is not routed (the target has no container yet) or redirects
/// itself would make the whole file invalid, so such a host is served normally instead.
fn drop_dangling_redirects(entries: &mut [RouteEntry]) {
    let plain: std::collections::HashSet<String> = entries
        .iter()
        .filter(|e| e.access.redirect.is_none())
        .map(|e| e.host.clone())
        .collect();
    for e in entries.iter_mut() {
        if e.access
            .redirect
            .as_ref()
            .is_some_and(|t| !plain.contains(t))
        {
            e.access.redirect = None;
        }
    }
}

/// The stored lists were validated on save; one that no longer parses is a database
/// error, not a reason to leave the domain open.
fn access_of(r: &sqlx::postgres::PgRow) -> Result<Access, sqlx::Error> {
    let bad = |e: &'static str| sqlx::Error::Decode(e.into());
    let user: Option<String> = r.try_get("basic_auth_user")?;
    let hash: Option<String> = r.try_get("basic_auth_hash")?;
    let allow: String = r.try_get("ip_allow")?;
    let on: bool = r.try_get("maintenance")?;
    let message: String = r.try_get("maintenance_message")?;
    let m_allow: String = r.try_get("maintenance_allow")?;
    let rps: Option<i32> = r.try_get("rate_rps")?;
    let burst: Option<i32> = r.try_get("rate_burst")?;
    let block: String = r.try_get("ip_block")?;
    let rate = match rps.zip(burst) {
        Some((rps, burst)) => Some(RateLimit {
            rps: u32::try_from(rps).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
            burst: u32::try_from(burst).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        }),
        None => None,
    };
    Ok(Access {
        auth: user.zip(hash).map(|(user, hash)| BasicAuth { user, hash }),
        allow: parse_cidr_list(&allow).map_err(bad)?,
        rate,
        block: parse_cidr_list(&block).map_err(bad)?,
        hsts: hsts_of(r)?,
        redirect: r.try_get("redirect_host")?,
        maintenance: if on {
            Some(Maintenance {
                message,
                allow: parse_cidr_list(&m_allow).map_err(bad)?,
            })
        } else {
            None
        },
        canary: None,
    })
}

/// Which proxy serves the server's apps, and the Traefik entrypoint name. A server the
/// database does not know gets the defaults; a stored value that no longer parses is a
/// database error, never a silent fallback to another mode.
pub async fn server_proxy_mode(
    pool: &PgPool,
    server: Uuid,
) -> Result<(ReverseProxy, String), sqlx::Error> {
    let row = sqlx::query("SELECT reverse_proxy, proxy_entrypoint FROM servers WHERE id = $1")
        .bind(server)
        .fetch_optional(pool)
        .await?;
    let Some(r) = row else {
        return Ok((ReverseProxy::Qalaa, DEFAULT_ENTRYPOINT.to_owned()));
    };
    let mode: String = r.try_get("reverse_proxy")?;
    let mode = ReverseProxy::parse(&mode)
        .ok_or_else(|| sqlx::Error::Decode("unknown reverse proxy mode".into()))?;
    Ok((mode, r.try_get("proxy_entrypoint")?))
}

/// The first host (or app without a domain) on `server` with a rule only `qalaa-proxy`
/// can enforce, stored whether or not its domain is verified yet. The SQL twin of
/// `proxy_external::first_unsupported`.
pub async fn first_ruled_host(pool: &PgPool, server: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(d.hostname, a.name)
         FROM apps a LEFT JOIN domains d ON d.app_id = a.id
              LEFT JOIN rollouts ro ON ro.app_id = a.id
         WHERE a.server_id = $1
           AND (a.maintenance OR ro.app_id IS NOT NULL OR d.basic_auth_user IS NOT NULL
                OR d.ip_allow <> '' OR d.ip_block <> '' OR d.rate_rps IS NOT NULL
                OR d.hsts_max_age IS NOT NULL OR d.redirect_to IS NOT NULL)
         ORDER BY 1 LIMIT 1",
    )
    .bind(server)
    .fetch_optional(pool)
    .await
}

/// Stores the mode and entrypoint of a server. False if there is no such server. The caller
/// has validated `entrypoint` with `valid_entrypoint`; the database checks it again.
pub async fn set_server_proxy_mode(
    pool: &PgPool,
    server: Uuid,
    mode: ReverseProxy,
    entrypoint: &str,
) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("UPDATE servers SET reverse_proxy = $2, proxy_entrypoint = $3 WHERE id = $1")
            .bind(server)
            .bind(mode.as_str())
            .bind(entrypoint)
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}

/// Records the container that now serves traffic, right after the proxy switched to it.
pub async fn set_current_container(
    pool: &PgPool,
    app: Uuid,
    container: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE apps SET current_container = $2 WHERE id = $1")
        .bind(app)
        .bind(container)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ConfigRow {
    pub version: u64,
    pub json: String,
    pub sha256: String,
}

fn config_of(r: &sqlx::postgres::PgRow) -> Result<ConfigRow, sqlx::Error> {
    let v: i64 = r.try_get("version")?;
    Ok(ConfigRow {
        version: u64::try_from(v).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        json: r.try_get("json")?,
        sha256: r.try_get("sha256")?,
    })
}

/// The highest version ever generated for the server, applied or not, so a failed
/// attempt never has its version number reused.
pub async fn max_version(pool: &PgPool, server: Uuid) -> Result<u64, sqlx::Error> {
    let v: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) FROM proxy_configs WHERE server_id = $1",
    )
    .bind(server)
    .fetch_one(pool)
    .await?;
    u64::try_from(v).map_err(|e| sqlx::Error::Decode(Box::new(e)))
}

pub async fn record_config(
    pool: &PgPool,
    server: Uuid,
    version: u64,
    json: &str,
    sha256: &str,
) -> Result<(), sqlx::Error> {
    let v = i64::try_from(version).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
    sqlx::query(
        "INSERT INTO proxy_configs (server_id, version, json, sha256) VALUES ($1, $2, $3, $4)",
    )
    .bind(server)
    .bind(v)
    .bind(json)
    .bind(sha256)
    .execute(pool)
    .await?;
    Ok(())
}

/// False if the version does not exist. Marking twice keeps the first time.
pub async fn mark_applied(pool: &PgPool, server: Uuid, version: u64) -> Result<bool, sqlx::Error> {
    let v = i64::try_from(version).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
    Ok(sqlx::query(
        "UPDATE proxy_configs SET applied_at = COALESCE(applied_at, now())
         WHERE server_id = $1 AND version = $2",
    )
    .bind(server)
    .bind(v)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// The newest config that was confirmed on the server: what the drift check compares to.
pub async fn latest_applied(pool: &PgPool, server: Uuid) -> Result<Option<ConfigRow>, sqlx::Error> {
    sqlx::query(
        "SELECT version, json, sha256 FROM proxy_configs
         WHERE server_id = $1 AND applied_at IS NOT NULL ORDER BY version DESC LIMIT 1",
    )
    .bind(server)
    .fetch_optional(pool)
    .await?
    .map(|r| config_of(&r))
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(host: &str, redirect: Option<&str>) -> RouteEntry {
        RouteEntry {
            host: host.into(),
            container: "web".into(),
            port: 80,
            access: Access {
                redirect: redirect.map(str::to_owned),
                ..Access::default()
            },
        }
    }

    #[test]
    fn a_redirect_to_an_unrouted_or_redirecting_host_is_dropped() {
        let mut v = vec![
            entry("example.com", None),
            entry("www.example.com", Some("example.com")),
            entry("old.example.com", Some("missing.example.com")),
            entry("chain.example.com", Some("www.example.com")),
        ];
        drop_dangling_redirects(&mut v);
        assert_eq!(v[1].access.redirect.as_deref(), Some("example.com"));
        assert_eq!(v[2].access.redirect, None);
        assert_eq!(v[3].access.redirect, None);
    }
}
