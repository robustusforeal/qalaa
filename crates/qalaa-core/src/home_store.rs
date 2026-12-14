//! Reads the facts the home page needs from stored rows, and keeps the dismissals.
//! Nothing here reaches a server: it only reads what monitoring and backups already wrote.

use std::collections::HashMap;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::home_cards::{AppFact, CertFact, Facts, FiringFact, ServerFact, TargetFact};
use crate::monitor::store::latest;
use crate::{apps, backups, store};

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

    let apps = apps::list_apps(pool)
        .await?
        .into_iter()
        .map(|a| AppFact {
            ok: ok.get(&a.id).copied(),
            id: a.id,
            name: a.name,
        })
        .collect();

    let failed = failed_backups(pool).await?;
    let targets = backups::list_targets(pool)
        .await?
        .into_iter()
        .map(|t| TargetFact {
            failed_backup: failed.get(&t.id).copied(),
            id: t.id,
            name: format!("{} / {}", t.app_name, t.name),
            enabled: t.enabled,
            next_run_at: t.next_run_at,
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
