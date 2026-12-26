//! Persistence for the public status page. Every query uses placeholders. `public_page`
//! is the only function whose result may reach a visitor without a session: it reads the
//! chosen name from `status_monitors` and nothing about the app itself.

use std::collections::HashMap;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::status::{
    DAYS, Incident, MAX_INCIDENTS, PublicMonitor, PublicPage, incidents, state_of, uptime_pct,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub enabled: bool,
    pub slug: String,
    pub title: String,
}

pub async fn get_config(pool: &PgPool) -> Result<Option<Config>, sqlx::Error> {
    let Some(r) = sqlx::query("SELECT enabled, slug, title FROM status_page")
        .fetch_optional(pool)
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(Config {
        enabled: r.try_get("enabled")?,
        slug: r.try_get("slug")?,
        title: r.try_get("title")?,
    }))
}

/// The chosen apps and their public names, in page order.
pub async fn list_selected(pool: &PgPool) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    let rows = sqlx::query("SELECT app_id, name FROM status_monitors ORDER BY position, name")
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("app_id")?, r.try_get("name")?)))
        .collect()
}

/// Replaces the page and its monitors in one transaction. The caller has checked that
/// every app id exists.
pub async fn save(
    pool: &PgPool,
    cfg: &Config,
    monitors: &[(Uuid, String)],
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO status_page (enabled, slug, title) VALUES ($1, $2, $3)
         ON CONFLICT (singleton) DO UPDATE
         SET enabled = $1, slug = $2, title = $3, updated_at = now()",
    )
    .bind(cfg.enabled)
    .bind(&cfg.slug)
    .bind(&cfg.title)
    .execute(&mut *tx)
    .await?;
    let ids: Vec<Uuid> = monitors.iter().map(|(id, _)| *id).collect();
    sqlx::query("DELETE FROM status_monitors WHERE NOT (app_id = ANY($1))")
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
    for (pos, (id, name)) in monitors.iter().enumerate() {
        sqlx::query(
            "INSERT INTO status_monitors (app_id, name, position) VALUES ($1, $2, $3)
             ON CONFLICT (app_id) DO UPDATE SET name = $2, position = $3",
        )
        .bind(id)
        .bind(name)
        .bind(i32::try_from(pos).unwrap_or(i32::MAX))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

/// Counts one health probe of a chosen app into today's row (UTC). Does nothing for an
/// app that is not on the page.
pub async fn record(pool: &PgPool, app: Uuid, healthy: bool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO status_daily (app_id, day, ok, total)
         SELECT app_id, (now() AT TIME ZONE 'utc')::date, $2, 1
         FROM status_monitors WHERE app_id = $1
         ON CONFLICT (app_id, day)
         DO UPDATE SET ok = status_daily.ok + $2, total = status_daily.total + 1",
    )
    .bind(app)
    .bind(i32::from(healthy))
    .execute(pool)
    .await?;
    Ok(())
}

/// Removes day rows older than the 90 days the page shows.
pub async fn prune(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM status_daily WHERE day <= (now() AT TIME ZONE 'utc')::date - $1::int",
    )
    .bind(i32::try_from(DAYS).unwrap_or(90))
    .execute(pool)
    .await?;
    Ok(done.rows_affected())
}

/// The page for a slug, or `None` when there is no such page or it is switched off. The
/// two cases are not told apart.
pub async fn public_page(pool: &PgPool, slug: &str) -> Result<Option<PublicPage>, sqlx::Error> {
    let Some(r) = sqlx::query("SELECT title FROM status_page WHERE enabled AND slug = $1")
        .bind(slug)
        .fetch_optional(pool)
        .await?
    else {
        return Ok(None);
    };
    let title: String = r.try_get("title")?;
    let chosen = list_selected(pool).await?;
    let ids: Vec<Uuid> = chosen.iter().map(|(id, _)| *id).collect();
    let targets: Vec<String> = ids.iter().map(|id| format!("app:{id}")).collect();

    let latest: HashMap<String, (f64, f64)> = sqlx::query(
        "SELECT DISTINCT ON (target) target,
                CASE metric WHEN 'app_unreachable' THEN 0 ELSE value END AS value,
                extract(epoch FROM (now() - at))::float8 AS age
         FROM metrics
         WHERE metric IN ('app_health_ok', 'app_unreachable') AND target = ANY($1)
           AND at > now() - interval '10 minutes'
         ORDER BY target, at DESC",
    )
    .bind(&targets)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok((
            r.try_get("target")?,
            (r.try_get("value")?, r.try_get("age")?),
        ))
    })
    .collect::<Result<_, sqlx::Error>>()?;

    let sums: HashMap<Uuid, (i64, i64)> = sqlx::query(
        "SELECT app_id, sum(ok)::bigint AS ok, sum(total)::bigint AS total
         FROM status_daily
         WHERE app_id = ANY($1) AND day > (now() AT TIME ZONE 'utc')::date - $2::int
         GROUP BY app_id",
    )
    .bind(&ids)
    .bind(i32::try_from(DAYS).unwrap_or(90))
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok((
            r.try_get("app_id")?,
            (r.try_get("ok")?, r.try_get("total")?),
        ))
    })
    .collect::<Result<_, sqlx::Error>>()?;

    let mut events: HashMap<String, Vec<(bool, i64)>> = HashMap::new();
    for r in sqlx::query(
        "SELECT target, event, extract(epoch FROM at)::bigint AS ts
         FROM alert_history
         WHERE metric = 'app_health_ok' AND target = ANY($1)
           AND at > now() - make_interval(days => $2::int)
         ORDER BY at ASC, id ASC",
    )
    .bind(&targets)
    .bind(i32::try_from(DAYS).unwrap_or(90))
    .fetch_all(pool)
    .await?
    {
        let event: String = r.try_get("event")?;
        events
            .entry(r.try_get("target")?)
            .or_default()
            .push((event == "firing", r.try_get("ts")?));
    }

    let monitors = chosen
        .into_iter()
        .map(|(id, name)| {
            let target = format!("app:{id}");
            let (ok, total) = sums.get(&id).copied().unwrap_or((0, 0));
            let mut inc: Vec<Incident> = incidents(events.get(&target).map_or(&[], Vec::as_slice));
            inc.reverse();
            inc.truncate(MAX_INCIDENTS);
            PublicMonitor {
                name,
                state: state_of(latest.get(&target).copied()),
                uptime_pct: uptime_pct(ok, total),
                incidents: inc,
            }
        })
        .collect();
    Ok(Some(PublicPage { title, monitors }))
}
