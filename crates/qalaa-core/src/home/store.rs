//! Reads the facts the home page needs from stored rows, and keeps the dismissals.
//! Nothing here reaches a server: it only reads what monitoring and backups already wrote.

use std::collections::HashMap;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::apps;
use crate::backup::records as backups;
use crate::home::cards::{AppFact, CertFact, Facts, FiringFact, ServerFact, TargetFact};
use crate::home::servers::ServerRow;
use crate::monitor::store::latest;
use crate::store;

/// Rules on these metrics have their own item (a down server, an expiring certificate),
/// so they are not listed a second time as failing monitors.
const OWN_ITEM_METRICS: [&str; 2] = ["server_up", "tls_days_left"];

fn target_id(target: &str, prefix: &str) -> Option<Uuid> {
    target.strip_prefix(prefix)?.parse().ok()
}

/// Gathers everything the page shows. `now` is unix seconds.
pub async fn load_facts(pool: &PgPool, now: i64) -> Result<Facts, sqlx::Error> {
    let samples = latest(pool).await?;
    let mut up: HashMap<Uuid, bool> = HashMap::new();
    let mut cpu: HashMap<Uuid, f64> = HashMap::new();
    let mut ok: HashMap<Uuid, bool> = HashMap::new();
    let mut certs: HashMap<String, f64> = HashMap::new();
    for s in &samples {
        match s.metric.as_str() {
            "server_up" => {
                if let Some(id) = target_id(&s.target, "server:") {
                    up.insert(id, s.value >= 1.0);
                }
            }
            "cpu_pct" => {
                if let Some(id) = target_id(&s.target, "server:") {
                    cpu.insert(id, s.value);
                }
            }
            "app_health_ok" => {
                if let Some(id) = target_id(&s.target, "app:") {
                    ok.insert(id, s.value >= 1.0);
                }
            }
            "tls_days_left" => {
                if let Some((_, host)) = s.target.split_once("/tls:") {
                    let e = certs.entry(host.to_owned()).or_insert(s.value);
                    *e = e.min(s.value);
                }
            }
            _ => {}
        }
    }

    let server_rows = store::list_server_records(pool).await?;
    let down: Vec<String> = server_rows
        .iter()
        .filter(|s| up.get(&s.id) == Some(&false))
        .map(|s| format!("server:{}", s.id))
        .collect();
    let last_up = last_up_times(pool, &down).await?;
    let servers = server_rows
        .iter()
        .map(|s| ServerFact {
            id: s.id,
            name: s.name.clone(),
            up: up.get(&s.id).copied(),
            last_up: last_up
                .get(&format!("server:{}", s.id))
                .copied()
                .unwrap_or(0),
            cpu: cpu.get(&s.id).copied(),
        })
        .collect();

    let bad_deploys = failed_deploys(pool).await?;
    let apps = apps::list_apps(pool)
        .await?
        .into_iter()
        .map(|a| AppFact {
            ok: ok.get(&a.id).copied(),
            failed_deploy: bad_deploys.get(&a.id).copied(),
            id: a.id,
            name: a.name,
        })
        .collect();

    let failed = failed_backups(pool).await?;
    let ok_since = last_ok_backups(pool).await?;
    let targets = backups::list_targets(pool)
        .await?
        .into_iter()
        .map(|t| TargetFact {
            failed_backup: failed.get(&t.id).copied(),
            id: t.id,
            name: format!("{} / {}", t.app_name, t.name),
            enabled: t.enabled,
            next_run_at: t.next_run_at,
            ok_since: ok_since.get(&t.id).copied().unwrap_or(now),
        })
        .collect();

    let mut certs: Vec<CertFact> = certs
        .into_iter()
        .map(|(host, days_left)| CertFact { host, days_left })
        .collect();
    certs.sort_by(|a, b| a.host.cmp(&b.host));

    let (monitors, monitors_up) = monitor_counts(pool).await?;
    Ok(Facts {
        now,
        servers,
        apps,
        targets,
        certs,
        firing: firing(pool).await?,
        users: store::list_users(pool).await?.len(),
        monitors,
        monitors_up,
        uptime_pct: uptime_30_days(pool).await?,
    })
}

/// Apps whose newest finished deployment failed, or is the automatic rollback of a bad one
/// (key `auto-`, asked for by no user: a caller may pick such a key too). A deployment still
/// running changes nothing yet.
async fn failed_deploys(pool: &PgPool) -> Result<HashMap<Uuid, Uuid>, sqlx::Error> {
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT app_id, id FROM (
             SELECT DISTINCT ON (app_id) app_id, id, status, idempotency_key, requested_by
             FROM deployments
             WHERE status IN ('succeeded', 'failed') ORDER BY app_id, created_at DESC
         ) newest WHERE status = 'failed'
             OR (starts_with(idempotency_key, 'auto-') AND requested_by = $1)",
    )
    .bind(Uuid::nil())
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Unix time of the newest sample that said "up", per target. Raw samples first, then the
/// hourly rows that replaced older raw samples.
async fn last_up_times(
    pool: &PgPool,
    targets: &[String],
) -> Result<HashMap<String, i64>, sqlx::Error> {
    if targets.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query(
        "SELECT t, max(ts)::bigint AS last_up FROM (
             SELECT target AS t, extract(epoch FROM at) AS ts FROM metrics
              WHERE metric = 'server_up' AND value >= 1 AND target = ANY($1)
             UNION ALL
             SELECT target, extract(epoch FROM hour) FROM metrics_hourly
              WHERE metric = 'server_up' AND max_value >= 1 AND target = ANY($1)
         ) x GROUP BY t",
    )
    .bind(targets)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("t")?, r.try_get("last_up")?)))
        .collect()
}

/// Per target, the unix time of its newest successful backup, or of its creation when it
/// never had one.
async fn last_ok_backups(pool: &PgPool) -> Result<HashMap<Uuid, i64>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT t.id AS target,
                COALESCE(extract(epoch FROM max(COALESCE(b.finished_at, b.created_at))),
                         extract(epoch FROM t.created_at))::bigint AS since
           FROM backup_targets t
           LEFT JOIN backups b ON b.target_id = t.id AND b.status = 'succeeded'
          GROUP BY t.id, t.created_at",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("target")?, r.try_get("since")?)))
        .collect()
}

/// Targets whose newest finished backup failed, with the id of that backup.
async fn failed_backups(pool: &PgPool) -> Result<HashMap<Uuid, Uuid>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT t.id AS target, b.id AS backup
           FROM backup_targets t
           JOIN LATERAL (SELECT id, status FROM backups
                          WHERE target_id = t.id AND status IN ('succeeded', 'failed')
                          ORDER BY created_at DESC, id LIMIT 1) b ON b.status = 'failed'",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("target")?, r.try_get("backup")?)))
        .collect()
}

async fn firing(pool: &PgPool) -> Result<Vec<FiringFact>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT s.rule_id, r.metric, s.target,
                COALESCE(s.breach_since, s.last_fired_at, 0) AS since
           FROM alert_state s JOIN alert_rules r ON r.id = s.rule_id
          WHERE s.firing AND r.enabled AND NOT (r.metric = ANY($1))
          ORDER BY s.target, r.metric",
    )
    .bind(OWN_ITEM_METRICS.map(String::from).to_vec())
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(FiringFact {
                rule: r.try_get("rule_id")?,
                metric: r.try_get("metric")?,
                target: r.try_get("target")?,
                since: r.try_get("since")?,
            })
        })
        .collect()
}

/// Enabled rules, and how many of them have nothing firing.
async fn monitor_counts(pool: &PgPool) -> Result<(usize, usize), sqlx::Error> {
    let (all, up): (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE NOT EXISTS
                 (SELECT 1 FROM alert_state s WHERE s.rule_id = r.id AND s.firing))
           FROM alert_rules r WHERE r.enabled",
    )
    .fetch_one(pool)
    .await?;
    Ok((all as usize, up as usize))
}

/// Share of server reachability samples that said up in the last 30 days, in percent.
/// Raw samples and the hourly rows are disjoint: rolling up deletes the raw rows.
async fn uptime_30_days(pool: &PgPool) -> Result<Option<f64>, sqlx::Error> {
    let pct: Option<f64> = sqlx::query_scalar(
        "SELECT (100 * sum(v * n) / sum(n))::float8 FROM (
             SELECT avg_value AS v, samples::float8 AS n FROM metrics_hourly
              WHERE metric = 'server_up' AND starts_with(target, 'server:')
                AND hour > now() - interval '30 days'
             UNION ALL
             SELECT value, 1::float8 FROM metrics
              WHERE metric = 'server_up' AND starts_with(target, 'server:')
                AND at > now() - interval '30 days'
         ) x",
    )
    .fetch_one(pool)
    .await?;
    Ok(pct)
}

/// One row per server for the home table: the newest stored sample of each metric (not
/// older than ten minutes), the apps of the server and the last good backup. One query,
/// no server contact. `now` is unix seconds.
pub async fn load_server_rows(pool: &PgPool, now: i64) -> Result<Vec<ServerRow>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT s.id, s.name,
            (SELECT value FROM metrics m WHERE m.target = 'server:' || s.id::text
                AND m.metric = 'server_up' AND m.at > now() - interval '10 minutes'
              ORDER BY m.at DESC LIMIT 1) AS up,
            (SELECT value FROM metrics m WHERE m.target = 'server:' || s.id::text
                AND m.metric = 'cpu_pct' AND m.at > now() - interval '10 minutes'
              ORDER BY m.at DESC LIMIT 1) AS cpu,
            (SELECT value FROM metrics m WHERE m.target = 'server:' || s.id::text
                AND m.metric = 'mem_pct' AND m.at > now() - interval '10 minutes'
              ORDER BY m.at DESC LIMIT 1) AS mem,
            (SELECT max(d.value) FROM (
                SELECT DISTINCT ON (m.target) m.value FROM metrics m
                 WHERE starts_with(m.target, 'server:' || s.id::text || '/disk:')
                   AND m.metric = 'disk_pct' AND m.at > now() - interval '10 minutes'
                 ORDER BY m.target, m.at DESC) d) AS disk,
            (SELECT count(*) FROM apps a WHERE a.server_id = s.id) AS apps_total,
            (SELECT count(*) FROM apps a WHERE a.server_id = s.id AND
                (SELECT m.value FROM metrics m WHERE m.target = 'app:' || a.id::text
                    AND m.metric = 'app_health_ok' AND m.at > now() - interval '10 minutes'
                  ORDER BY m.at DESC LIMIT 1) >= 1) AS apps_running,
            (SELECT count(*) FROM apps a WHERE a.server_id = s.id AND EXISTS
                (SELECT 1 FROM metrics m WHERE m.target = 'app:' || a.id::text
                    AND m.metric = 'app_health_ok'
                    AND m.at > now() - interval '10 minutes')) AS apps_probed,
            (SELECT max(extract(epoch FROM COALESCE(b.finished_at, b.created_at)))::bigint
               FROM backups b JOIN backup_targets t ON t.id = b.target_id
              WHERE t.server_id = s.id AND b.status = 'succeeded') AS last_backup,
            EXISTS (SELECT 1 FROM backup_targets t WHERE t.server_id = s.id
                       AND t.enabled AND extract(epoch FROM t.next_run_at) < $1) AS overdue
           FROM servers s ORDER BY s.name",
    )
    .bind(now as f64)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            let up: Option<f64> = r.try_get("up")?;
            Ok(ServerRow {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
                up: up.map(|v| v >= 1.0),
                cpu: r.try_get("cpu")?,
                mem: r.try_get("mem")?,
                disk: r.try_get("disk")?,
                apps_total: r.try_get::<i64, _>("apps_total")? as usize,
                apps_running: r.try_get::<i64, _>("apps_running")? as usize,
                apps_probed: r.try_get::<i64, _>("apps_probed")? as usize,
                last_backup: r.try_get("last_backup")?,
                backup_overdue: r.try_get("overdue")?,
            })
        })
        .collect()
}

// ---- dismissals ------------------------------------------------------------

/// Item key to the fingerprint this user dismissed it with.
pub async fn dismissals(pool: &PgPool, user: Uuid) -> Result<HashMap<String, String>, sqlx::Error> {
    let rows = sqlx::query("SELECT item_key, fingerprint FROM home_dismissals WHERE user_id = $1")
        .bind(user)
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("item_key")?, r.try_get("fingerprint")?)))
        .collect()
}

/// Remembers that this user dismissed the item in this state. A newer dismissal of the
/// same item replaces the older one.
pub async fn dismiss(
    pool: &PgPool,
    user: Uuid,
    key: &str,
    fingerprint: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO home_dismissals (user_id, item_key, fingerprint) VALUES ($1, $2, $3)
         ON CONFLICT (user_id, item_key)
         DO UPDATE SET fingerprint = EXCLUDED.fingerprint, dismissed_at = now()",
    )
    .bind(user)
    .bind(key)
    .bind(fingerprint)
    .execute(pool)
    .await?;
    Ok(())
}
