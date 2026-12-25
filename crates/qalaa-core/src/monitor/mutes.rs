//! Mutes for maintenance. A muted alert is recorded in the history and not sent. It is never
//! dropped: one that still fires when the mute ends is sent then.

use sqlx::{PgPool, Row};
use uuid::Uuid;

/// The lengths a mute can have, in minutes. There is none without an end.
pub const MINUTES: [i64; 5] = [30, 60, 240, 720, 1440];

/// The history `delivery` of an alert that was not sent because of a mute.
pub const MUTED: &str = "muted";

#[derive(Debug, Clone)]
pub struct Mute {
    pub id: Uuid,
    pub server_id: Option<Uuid>,
    pub app_id: Option<Uuid>,
    /// Unix seconds.
    pub until: i64,
}

/// Mutes one server or one app. `None` when it is not registered.
pub async fn add(
    pool: &PgPool,
    server: Option<Uuid>,
    app: Option<Uuid>,
    minutes: i64,
) -> Result<Option<Uuid>, sqlx::Error> {
    let added = sqlx::query_scalar(
        "INSERT INTO alert_mutes (server_id, app_id, until)
         VALUES ($1, $2, now() + make_interval(mins => $3::int)) RETURNING id",
    )
    .bind(server)
    .bind(app)
    .bind(i32::try_from(minutes).unwrap_or(0))
    .fetch_one(pool)
    .await;
    match added {
        Ok(id) => Ok(Some(id)),
        Err(sqlx::Error::Database(e)) if e.is_foreign_key_violation() => Ok(None),
        Err(e) => Err(e),
    }
}

/// The mutes in force.
pub async fn list(pool: &PgPool) -> Result<Vec<Mute>, sqlx::Error> {
    sqlx::query(
        "SELECT id, server_id, app_id, extract(epoch FROM until)::bigint AS until
         FROM alert_mutes WHERE until > now() ORDER BY until",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok(Mute {
            id: r.try_get("id")?,
            server_id: r.try_get("server_id")?,
            app_id: r.try_get("app_id")?,
            until: r.try_get("until")?,
        })
    })
    .collect()
}

pub async fn remove(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM alert_mutes WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected()
        == 1)
}

pub async fn prune(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM alert_mutes WHERE until <= now()")
        .execute(pool)
        .await?;
    Ok(())
}

/// Whether an alert of this target is not to be sent now. A server's mute covers its disks,
/// containers, certificates and apps. An app in maintenance mode is muted for its health.
/// Failed jobs and security checks are never muted: a reboot does not explain them.
pub async fn covers(pool: &PgPool, target: &str, metric: &str) -> Result<bool, sqlx::Error> {
    if matches!(metric, "job_ok" | "security_ok") {
        return Ok(false);
    }
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM alert_mutes m
             LEFT JOIN apps a ON a.id = m.app_id OR a.server_id = m.server_id
             WHERE m.until > now() AND (
                 starts_with($1, 'server:' || m.server_id)
                 OR starts_with($1, 'container:' || m.server_id)
                 OR $1 = 'app:' || a.id
                 OR (m.app_id IS NOT NULL
                     AND $1 = 'container:' || a.server_id || '/' || a.current_container)))
         OR EXISTS (
             SELECT 1 FROM apps a
             WHERE a.maintenance AND $2 IN ('app_health_ok', 'container_running')
               AND ($1 = 'app:' || a.id
                    OR $1 = 'container:' || a.server_id || '/' || a.current_container))",
    )
    .bind(target)
    .bind(metric)
    .fetch_one(pool)
    .await
}

/// Whether the alert that the `resolved` history row ends was itself muted. Only then is its
/// end muted too: whoever was told of a problem is told it is over.
pub async fn ends_a_muted_alert(
    db: impl sqlx::PgExecutor<'_>,
    resolved: i64,
) -> Result<bool, sqlx::Error> {
    let delivery: Option<String> = sqlx::query_scalar(
        "SELECT f.delivery FROM alert_history r
         JOIN alert_history f ON f.target = r.target AND f.rule_id = r.rule_id
              AND f.event = 'firing' AND f.id < r.id
         WHERE r.id = $1 ORDER BY f.id DESC LIMIT 1",
    )
    .bind(resolved)
    .fetch_optional(db)
    .await?;
    Ok(delivery.as_deref() == Some(MUTED))
}

/// An alert that was muted and still fires.
#[derive(Debug, Clone)]
pub struct Held {
    pub history_id: i64,
    pub metric: String,
    pub severity: String,
    pub target: String,
    pub label: String,
    pub value: Option<f64>,
    pub threshold: f64,
}

pub async fn held(pool: &PgPool) -> Result<Vec<Held>, sqlx::Error> {
    sqlx::query(
        "SELECT h.id, h.metric, h.severity, h.target, h.label, h.value, h.threshold
         FROM alert_state s
         JOIN LATERAL (
             SELECT * FROM alert_history h
             WHERE h.rule_id = s.rule_id AND h.target = s.target
             ORDER BY h.id DESC LIMIT 1
         ) h ON true
         WHERE s.firing AND h.event = 'firing' AND h.delivery = $1",
    )
    .bind(MUTED)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok(Held {
            history_id: r.try_get("id")?,
            metric: r.try_get("metric")?,
            severity: r.try_get("severity")?,
            target: r.try_get("target")?,
            label: r.try_get("label")?,
            value: r.try_get("value")?,
            threshold: r.try_get("threshold")?,
        })
    })
    .collect()
}

/// The apps in maintenance mode.
pub async fn in_maintenance(pool: &PgPool) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM apps WHERE maintenance")
        .fetch_all(pool)
        .await
}
