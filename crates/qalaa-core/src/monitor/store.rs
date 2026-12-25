//! Persistence for samples, rules, alert state and history, and the webhook settings.
//! All queries use placeholders. The webhook secret is stored sealed and read back only
//! by the code that signs a delivery.

use std::collections::HashMap;

use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use super::rules::{NewRule, Op, Rule, Severity, State};
use super::usage;
use super::{Cutoffs, Entity, Sample};
use crate::auth::AuthError;
use crate::auth::crypto::SecretBox;

// ---- samples ---------------------------------------------------------------

/// Writes one round of samples with the time of the insert.
pub async fn insert_samples(
    pool: &PgPool,
    server: Uuid,
    samples: &[Sample],
) -> Result<(), sqlx::Error> {
    if samples.is_empty() {
        return Ok(());
    }
    let targets: Vec<String> = samples.iter().map(|s| s.entity.target(server)).collect();
    let metrics: Vec<&str> = samples.iter().map(|s| s.metric).collect();
    let values: Vec<f64> = samples.iter().map(|s| s.value).collect();
    sqlx::query(
        "INSERT INTO metrics (target, metric, value)
         SELECT * FROM UNNEST($1::text[], $2::text[], $3::float8[])",
    )
    .bind(&targets)
    .bind(&metrics)
    .bind(&values)
    .execute(pool)
    .await?;
    Ok(())
}

/// Convenience for the one sample that has no entity of its own to name.
pub fn server_up(up: bool) -> Sample {
    Sample {
        entity: Entity::Server,
        metric: "server_up",
        value: f64::from(u8::from(up)),
    }
}

/// The lowest value of `metric` in the last `secs` seconds, per target that starts with
/// `prefix`. Used to count restarts inside a window.
pub async fn lowest_since(
    pool: &PgPool,
    prefix: &str,
    metric: &str,
    secs: i64,
) -> Result<HashMap<String, f64>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT target, min(value) AS low FROM metrics
         WHERE starts_with(target, $1) AND metric = $2 AND at > now() - make_interval(secs => $3::float8)
         GROUP BY target",
    )
    .bind(prefix)
    .bind(metric)
    .bind(secs as f64)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("target")?, r.try_get("low")?)))
        .collect()
}

#[derive(Debug, Clone)]
pub struct Latest {
    pub target: String,
    pub metric: String,
    pub value: f64,
    /// Seconds since the sample was taken.
    pub age_secs: f64,
}

/// The newest sample of every (target, metric) from the last ten minutes.
pub async fn latest(pool: &PgPool) -> Result<Vec<Latest>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT DISTINCT ON (target, metric) target, metric, value,
                extract(epoch FROM (now() - at))::float8 AS age
         FROM metrics WHERE at > now() - interval '10 minutes'
         ORDER BY target, metric, at DESC",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(Latest {
                target: r.try_get("target")?,
                metric: r.try_get("metric")?,
                value: r.try_get("value")?,
                age_secs: r.try_get("age")?,
            })
        })
        .collect()
}

/// The values of each (target, metric) pair over the last `secs` seconds, oldest first.
pub async fn series(
    pool: &PgPool,
    targets: &[String],
    metrics: &[&str],
    secs: i64,
) -> Result<HashMap<(String, String), Vec<f64>>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT target, metric, value FROM metrics
         WHERE target = ANY($1) AND metric = ANY($2) AND at > now() - make_interval(secs => $3::float8)
         ORDER BY at",
    )
    .bind(targets)
    .bind(metrics)
    .bind(secs as f64)
    .fetch_all(pool)
    .await?;
    let mut out: HashMap<(String, String), Vec<f64>> = HashMap::new();
    for r in &rows {
        out.entry((r.try_get("target")?, r.try_get("metric")?))
            .or_default()
            .push(r.try_get("value")?);
    }
    Ok(out)
}

/// The points of one series, oldest first. Recent rows come from the raw table and older ones
/// from the hourly table; each raw row weighs 1 and each hourly row the number of rows it
/// stands for, so rolling samples up does not change a value. A bucket nobody sampled has no
/// point, which a chart shows as a gap.
pub async fn usage_series(
    pool: &PgPool,
    target: &str,
    metric: &str,
    range: usage::Range,
    now: i64,
) -> Result<Vec<usage::Point>, sqlx::Error> {
    let bucket = range.bucket_secs() as f64;
    let rows = sqlx::query(
        "SELECT (floor(t / $4::float8) * $4::float8)::bigint AS b,
                (sum(v * w) / sum(w))::float8 AS a, max(mx)::float8 AS m, sum(w)::bigint AS n FROM (
             SELECT extract(epoch FROM at)::float8 AS t, value AS v, value AS mx, 1::float8 AS w
               FROM metrics
              WHERE target = $1 AND metric = $2 AND at >= to_timestamp($3::bigint::float8)
             UNION ALL
             SELECT extract(epoch FROM hour)::float8, avg_value, max_value, samples::float8
               FROM metrics_hourly
              WHERE target = $1 AND metric = $2 AND hour >= to_timestamp($5::bigint::float8)
         ) s GROUP BY 1 ORDER BY 1",
    )
    .bind(target)
    .bind(metric)
    .bind(now - range.secs())
    .bind(bucket)
    // An hourly row stands for its whole hour, so the one that holds the start of the window
    // is kept (a window that starts at 12:30 needs the 12:00 row).
    .bind(super::hour_start(now - range.secs()))
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(usage::Point {
                at: r.try_get("b")?,
                avg: r.try_get("a")?,
                max: r.try_get("m")?,
                n: r.try_get("n")?,
            })
        })
        .collect()
}

/// The average of each (target, metric) over the last `secs` seconds of raw rows. A pair
/// with no rows is not in the map.
pub async fn usage_average(
    pool: &PgPool,
    targets: &[String],
    metrics: &[&str],
    secs: i64,
) -> Result<HashMap<(String, String), f64>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT target, metric, avg(value)::float8 AS a FROM metrics
         WHERE target = ANY($1) AND metric = ANY($2) AND at > now() - make_interval(secs => $3::float8)
         GROUP BY target, metric",
    )
    .bind(targets)
    .bind(metrics)
    .bind(secs as f64)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok((
                (r.try_get("target")?, r.try_get("metric")?),
                r.try_get("a")?,
            ))
        })
        .collect()
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    pub rolled_rows: u64,
    pub raw_deleted: u64,
    pub hourly_deleted: u64,
    pub history_deleted: u64,
}

/// Rolls raw rows older than the cut-off into hourly rows and deletes them, then drops
/// what is past its keep time. One transaction, so a failure leaves both tables as they
/// were. The cut-off is on a whole hour, so each hour is rolled once, complete.
pub async fn rollup_and_prune(pool: &PgPool, c: Cutoffs, now: i64) -> Result<Pruned, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let rolled = sqlx::query(
        "INSERT INTO metrics_hourly (target, metric, hour, avg_value, max_value, samples)
         SELECT target, metric, date_trunc('hour', at, 'UTC'), avg(value), max(value), count(*)::int
         FROM metrics WHERE at < to_timestamp($1::bigint::float8) GROUP BY 1, 2, 3
         ON CONFLICT (target, metric, hour) DO NOTHING",
    )
    .bind(c.raw_before)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let raw = sqlx::query("DELETE FROM metrics WHERE at < to_timestamp($1::bigint::float8)")
        .bind(c.raw_before)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let hourly =
        sqlx::query("DELETE FROM metrics_hourly WHERE hour < to_timestamp($1::bigint::float8)")
            .bind(c.hourly_before)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    let history =
        sqlx::query("DELETE FROM alert_history WHERE at < to_timestamp($1::bigint::float8)")
            .bind(c.history_before)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    // Delivery history of outgoing webhooks is kept as long as the hourly rows.
    sqlx::query(
        "DELETE FROM webhook_deliveries WHERE created_at < to_timestamp($1::bigint::float8)",
    )
    .bind(c.hourly_before)
    .execute(&mut *tx)
    .await?;
    // A state that is quiet and older than the longest cooldown (7 days) holds nothing.
    sqlx::query(
        "DELETE FROM alert_state
         WHERE NOT firing AND breach_since IS NULL AND coalesce(last_fired_at, 0) < $1::bigint",
    )
    .bind(now - 8 * 86_400)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Pruned {
        rolled_rows: rolled,
        raw_deleted: raw,
        hourly_deleted: hourly,
        history_deleted: history,
    })
}

// ---- rules -----------------------------------------------------------------

fn rule_of(r: &PgRow) -> Result<Rule, sqlx::Error> {
    let op: String = r.try_get("op")?;
    let sev: String = r.try_get("severity")?;
    let for_secs: i32 = r.try_get("for_secs")?;
    let cooldown: i32 = r.try_get("cooldown_secs")?;
    Ok(Rule {
        id: r.try_get("id")?,
        metric: r.try_get("metric")?,
        op: Op::parse(&op).ok_or_else(|| sqlx::Error::Decode("unknown op".into()))?,
        threshold: r.try_get("threshold")?,
        for_secs: i64::from(for_secs),
        severity: Severity::parse(&sev)
            .ok_or_else(|| sqlx::Error::Decode("unknown severity".into()))?,
        cooldown_secs: i64::from(cooldown),
        server_id: r.try_get("server_id")?,
        app_id: r.try_get("app_id")?,
        enabled: r.try_get("enabled")?,
    })
}

pub async fn list_rules(pool: &PgPool) -> Result<Vec<Rule>, sqlx::Error> {
    sqlx::query(
        "SELECT id, metric, op, threshold, for_secs, severity, cooldown_secs, server_id, app_id, enabled
         FROM alert_rules ORDER BY created_at, id",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(rule_of)
    .collect()
}

/// `Ok(None)` when the server or app named by the scope does not exist.
pub async fn add_rule(pool: &PgPool, r: &NewRule) -> Result<Option<Uuid>, sqlx::Error> {
    let res = sqlx::query_scalar(
        "INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs, server_id, app_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(&r.metric)
    .bind(r.op.as_str())
    .bind(r.threshold)
    .bind(i32::try_from(r.for_secs).unwrap_or(i32::MAX))
    .bind(r.severity.as_str())
    .bind(i32::try_from(r.cooldown_secs).unwrap_or(i32::MAX))
    .bind(r.server_id)
    .bind(r.app_id)
    .fetch_one(pool)
    .await;
    match res {
        Ok(id) => Ok(Some(id)),
        Err(sqlx::Error::Database(e)) if e.is_foreign_key_violation() => Ok(None),
        Err(e) => Err(e),
    }
}

pub async fn delete_rule(db: impl sqlx::PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM alert_rules WHERE id = $1")
        .bind(id)
        .execute(db)
        .await?
        .rows_affected()
        == 1)
}

pub async fn set_rule_enabled(pool: &PgPool, id: Uuid, on: bool) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("UPDATE alert_rules SET enabled = $2 WHERE id = $1")
            .bind(id)
            .bind(on)
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}

// ---- state -----------------------------------------------------------------

pub async fn load_states(pool: &PgPool) -> Result<HashMap<(Uuid, String), State>, sqlx::Error> {
    let rows =
        sqlx::query("SELECT rule_id, target, breach_since, firing, last_fired_at FROM alert_state")
            .fetch_all(pool)
            .await?;
    rows.iter()
        .map(|r| {
            Ok((
                (r.try_get("rule_id")?, r.try_get("target")?),
                State {
                    breach_since: r.try_get("breach_since")?,
                    firing: r.try_get("firing")?,
                    last_fired_at: r.try_get("last_fired_at")?,
                },
            ))
        })
        .collect()
}

/// A state with nothing in it is not stored.
pub async fn save_state(
    db: impl sqlx::PgExecutor<'_>,
    rule: Uuid,
    target: &str,
    s: &State,
) -> Result<(), sqlx::Error> {
    if *s == State::default() {
        sqlx::query("DELETE FROM alert_state WHERE rule_id = $1 AND target = $2")
            .bind(rule)
            .bind(target)
            .execute(db)
            .await?;
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO alert_state (rule_id, target, breach_since, firing, last_fired_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (rule_id, target) DO UPDATE
           SET breach_since = EXCLUDED.breach_since, firing = EXCLUDED.firing,
               last_fired_at = EXCLUDED.last_fired_at",
    )
    .bind(rule)
    .bind(target)
    .bind(s.breach_since)
    .bind(s.firing)
    .bind(s.last_fired_at)
    .execute(db)
    .await?;
    Ok(())
}

/// The (rule, target) pairs that are firing, with whether the rule is switched on.
pub async fn firing_states(pool: &PgPool) -> Result<Vec<(Uuid, String, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.rule_id, s.target, r.enabled FROM alert_state s
         JOIN alert_rules r ON r.id = s.rule_id WHERE s.firing",
    )
    .fetch_all(pool)
    .await
}

/// A firing alert that was ended without a sample back inside the limit.
#[derive(Debug, Clone)]
pub struct Ended {
    pub history_id: i64,
    pub metric: String,
    pub severity: String,
    pub target: String,
    pub label: String,
    pub threshold: f64,
}

/// Drops the state of a rule and target and, if it was firing, writes its `resolved` row in
/// the same statement. Of two callers only one gets the row.
pub async fn end_firing(
    db: impl sqlx::PgExecutor<'_>,
    rule: Uuid,
    target: &str,
) -> Result<Option<Ended>, sqlx::Error> {
    let row = sqlx::query(
        "WITH gone AS (
             DELETE FROM alert_state WHERE rule_id = $1 AND target = $2 AND firing
             RETURNING rule_id, target
         )
         INSERT INTO alert_history (event, rule_id, metric, severity, target, label, threshold)
         SELECT 'resolved', r.id, r.metric, r.severity, g.target,
                coalesce((SELECT h.label FROM alert_history h
                          WHERE h.rule_id = g.rule_id AND h.target = g.target
                          ORDER BY h.id DESC LIMIT 1), g.target),
                r.threshold
         FROM gone g JOIN alert_rules r ON r.id = g.rule_id
         RETURNING id, metric, severity, target, label, threshold",
    )
    .bind(rule)
    .bind(target)
    .fetch_optional(db)
    .await?;
    row.map(|r| {
        Ok(Ended {
            history_id: r.try_get("id")?,
            metric: r.try_get("metric")?,
            severity: r.try_get("severity")?,
            target: r.try_get("target")?,
            label: r.try_get("label")?,
            threshold: r.try_get("threshold")?,
        })
    })
    .transpose()
}

/// Forgets how long the targets of a rule have been in breach.
pub async fn forget_breaches(pool: &PgPool, rule: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM alert_state WHERE rule_id = $1 AND NOT firing")
        .bind(rule)
        .execute(pool)
        .await?;
    Ok(())
}

// ---- history ---------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct NewHistory<'a> {
    /// `firing` or `resolved`.
    pub event: &'a str,
    pub rule_id: Option<Uuid>,
    pub metric: &'a str,
    pub severity: &'a str,
    pub target: &'a str,
    pub label: &'a str,
    pub value: Option<f64>,
    pub threshold: f64,
}

pub async fn add_history(
    db: impl sqlx::PgExecutor<'_>,
    h: &NewHistory<'_>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO alert_history (event, rule_id, metric, severity, target, label, value, threshold)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
    )
    .bind(h.event)
    .bind(h.rule_id)
    .bind(h.metric)
    .bind(h.severity)
    .bind(h.target)
    .bind(h.label)
    .bind(h.value)
    .bind(h.threshold)
    .fetch_one(db)
    .await
}

pub async fn set_delivery(
    db: impl sqlx::PgExecutor<'_>,
    id: i64,
    delivery: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE alert_history SET delivery = $2 WHERE id = $1")
        .bind(id)
        .bind(delivery)
        .execute(db)
        .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct HistoryRow {
    pub id: i64,
    /// Unix seconds.
    pub at: i64,
    pub event: String,
    pub metric: String,
    pub severity: String,
    pub label: String,
    pub value: Option<f64>,
    pub threshold: f64,
    pub delivery: String,
}

pub async fn list_history(pool: &PgPool, limit: i64) -> Result<Vec<HistoryRow>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT id, extract(epoch FROM at)::bigint AS at, event, metric, severity, label, value, threshold, delivery
         FROM alert_history ORDER BY id DESC LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(HistoryRow {
                id: r.try_get("id")?,
                at: r.try_get("at")?,
                event: r.try_get("event")?,
                metric: r.try_get("metric")?,
                severity: r.try_get("severity")?,
                label: r.try_get("label")?,
                value: r.try_get("value")?,
                threshold: r.try_get("threshold")?,
                delivery: r.try_get("delivery")?,
            })
        })
        .collect()
}

/// Targets that are firing now, with their label from the newest history row.
pub async fn firing_targets(pool: &PgPool) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT s.target FROM alert_state s
         JOIN alert_rules r ON r.id = s.rule_id WHERE s.firing AND r.enabled",
    )
    .fetch_all(pool)
    .await
}

// ---- webhook ---------------------------------------------------------------

pub(crate) const WEBHOOK_AAD: &[u8] = b"alert-webhook";

#[derive(Debug, Clone)]
pub struct WebhookView {
    pub url: String,
    pub enabled: bool,
}

pub struct WebhookConfig {
    pub url: String,
    pub secret: Vec<u8>,
    pub enabled: bool,
}

impl std::fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookConfig")
            .field("url", &self.url)
            .field("secret", &"<redacted>")
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WebhookStoreError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("secret: {0}")]
    Seal(#[from] AuthError),
}

pub async fn webhook_view(pool: &PgPool) -> Result<Option<WebhookView>, sqlx::Error> {
    let row = sqlx::query("SELECT url, enabled FROM alert_webhook WHERE singleton")
        .fetch_optional(pool)
        .await?;
    row.map(|r| {
        Ok(WebhookView {
            url: r.try_get("url")?,
            enabled: r.try_get("enabled")?,
        })
    })
    .transpose()
}

/// Saves the URL. With a new `secret` the stored one is replaced; without one the old
/// secret stays. Returns false when there is no secret yet and none was given.
pub async fn put_webhook(
    pool: &PgPool,
    vault: &SecretBox,
    url: &str,
    secret: Option<&[u8]>,
    enabled: bool,
) -> Result<bool, WebhookStoreError> {
    match secret {
        Some(s) => {
            let sealed = vault.seal(s, WEBHOOK_AAD)?;
            sqlx::query(
                "INSERT INTO alert_webhook (singleton, url, secret_enc, enabled) VALUES (true, $1, $2, $3)
                 ON CONFLICT (singleton) DO UPDATE
                   SET url = EXCLUDED.url, secret_enc = EXCLUDED.secret_enc,
                       enabled = EXCLUDED.enabled, updated_at = now()",
            )
            .bind(url)
            .bind(sealed)
            .bind(enabled)
            .execute(pool)
            .await?;
            Ok(true)
        }
        None => Ok(sqlx::query(
            "UPDATE alert_webhook SET url = $1, enabled = $2, updated_at = now() WHERE singleton",
        )
        .bind(url)
        .bind(enabled)
        .execute(pool)
        .await?
        .rows_affected()
            == 1),
    }
}

pub async fn delete_webhook(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM alert_webhook")
        .execute(pool)
        .await?;
    Ok(())
}

/// The webhook with its secret opened. Only the delivery code calls this.
pub async fn get_webhook(
    pool: &PgPool,
    vault: &SecretBox,
) -> Result<Option<WebhookConfig>, WebhookStoreError> {
    let row = sqlx::query("SELECT url, secret_enc, enabled FROM alert_webhook WHERE singleton")
        .fetch_optional(pool)
        .await?;
    let Some(r) = row else {
        return Ok(None);
    };
    let sealed: Vec<u8> = r.try_get("secret_enc")?;
    Ok(Some(WebhookConfig {
        url: r.try_get("url")?,
        secret: vault.open(&sealed, WEBHOOK_AAD)?,
        enabled: r.try_get("enabled")?,
    }))
}

/// The counts the metrics endpoint shows about the panel itself: deployments by status, alert
/// deliveries by channel and result (from the words `alert_history.delivery` holds, for
/// example `email:ok slack:failed`, plus the outgoing webhooks), and the age of the last
/// successful backup.
pub async fn panel_counts(pool: &PgPool) -> Result<super::prom::PanelCounts, sqlx::Error> {
    let deployments: Vec<(String, i64)> =
        sqlx::query_as("SELECT status, count(*) FROM deployments GROUP BY status")
            .fetch_all(pool)
            .await?;
    let mut deliveries: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT split_part(p, ':', 1), split_part(p, ':', 2), count(*)
         FROM alert_history, unnest(string_to_array(delivery, ' ')) AS p
         WHERE delivery <> '' GROUP BY 1, 2",
    )
    .fetch_all(pool)
    .await?;
    let hooks: Vec<(String, i64)> = sqlx::query_as(
        "SELECT status, count(*) FROM webhook_deliveries WHERE status <> 'pending' GROUP BY status",
    )
    .fetch_all(pool)
    .await?;
    deliveries.extend(
        hooks
            .into_iter()
            .map(|(s, n)| ("outgoing".to_owned(), s, n)),
    );
    let backup_age_secs: Option<f64> = sqlx::query_scalar(
        "SELECT extract(epoch FROM (now() - max(finished_at)))::float8
         FROM backups WHERE status = 'succeeded'",
    )
    .fetch_one(pool)
    .await?;
    Ok(super::prom::PanelCounts {
        monitor_age_secs: None,
        deployments,
        deliveries,
        backup_age_secs,
    })
}
