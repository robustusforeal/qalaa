//! The stored queue of alert notifications. A notice is one event to tell; it has one row
//! per channel, and each row is sent, retried and finished on its own.

use std::time::Duration;

use sqlx::{PgPool, Row};
use uuid::Uuid;

/// One event to tell, the same for every channel.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub history_id: Option<i64>,
    /// `firing` or `resolved`.
    pub event: String,
    pub metric: String,
    pub severity: String,
    pub target: String,
    pub label: String,
    pub value: Option<f64>,
    pub threshold: f64,
    /// Unix seconds of the event.
    pub at: i64,
    /// Why it failed, already redacted.
    pub detail: String,
}

/// One channel of one notice that is due.
#[derive(Debug, Clone)]
pub struct Due {
    pub id: i64,
    pub notice: Uuid,
    pub channel: String,
    /// Tries already made.
    pub attempts: u32,
    pub message: Message,
}

/// Queues the notice for each channel.
pub async fn enqueue(
    db: impl sqlx::PgExecutor<'_>,
    m: &Message,
    channels: &[&str],
) -> Result<Uuid, sqlx::Error> {
    let notice = Uuid::new_v4();
    let channels: Vec<String> = channels.iter().map(|c| (*c).to_owned()).collect();
    sqlx::query(
        "INSERT INTO alert_outbox
             (notice, history_id, channel, event, metric, severity, target, label, value, threshold, at,\n              detail)
         SELECT $1, $2, c, $3, $4, $5, $6, $7, $8, $9, $10, $12 FROM unnest($11::text[]) AS c",
    )
    .bind(notice)
    .bind(m.history_id)
    .bind(&m.event)
    .bind(&m.metric)
    .bind(&m.severity)
    .bind(&m.target)
    .bind(&m.label)
    .bind(m.value)
    .bind(m.threshold)
    .bind(m.at)
    .bind(channels)
    .bind(&m.detail)
    .execute(db)
    .await?;
    Ok(notice)
}

/// The rows to send now, oldest first. A row waits while an older one for the same channel
/// and target is still pending, so a "resolved" never arrives before its "firing". One that
/// has waited more than a day is ended as failed instead of being sent as if it were news.
pub async fn due(pool: &PgPool) -> Result<Vec<Due>, sqlx::Error> {
    sqlx::query(
        "UPDATE alert_outbox SET status = 'failed', error = 'not sent within a day', updated_at = now()
         WHERE status = 'pending' AND created_at < now() - interval '1 day'",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "SELECT id, notice, channel, attempts, history_id, event, metric, severity, target,
                label, value, threshold, at, detail
           FROM alert_outbox o
          WHERE status = 'pending' AND next_at <= now()
            AND NOT EXISTS (SELECT 1 FROM alert_outbox p
                             WHERE p.status = 'pending' AND p.channel = o.channel
                               AND p.target = o.target AND p.metric = o.metric AND p.id < o.id)
          ORDER BY id LIMIT 100",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        let attempts: i32 = r.try_get("attempts")?;
        Ok(Due {
            id: r.try_get("id")?,
            notice: r.try_get("notice")?,
            channel: r.try_get("channel")?,
            attempts: u32::try_from(attempts).unwrap_or(0),
            message: Message {
                history_id: r.try_get("history_id")?,
                event: r.try_get("event")?,
                metric: r.try_get("metric")?,
                severity: r.try_get("severity")?,
                target: r.try_get("target")?,
                label: r.try_get("label")?,
                value: r.try_get("value")?,
                threshold: r.try_get("threshold")?,
                at: r.try_get("at")?,
                detail: r.try_get("detail")?,
            },
        })
    })
    .collect()
}

/// A try failed and another is due after `wait`.
pub async fn retry_later(
    pool: &PgPool,
    id: i64,
    attempts: u32,
    wait: Duration,
    error: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE alert_outbox
            SET attempts = $2, next_at = now() + make_interval(secs => $3::float8), error = $4,
                updated_at = now()
          WHERE id = $1",
    )
    .bind(id)
    .bind(i32::try_from(attempts).unwrap_or(i32::MAX))
    .bind(wait.as_secs_f64())
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

/// The last try of one channel: it was sent, or it never will be.
pub async fn finish(
    pool: &PgPool,
    id: i64,
    attempts: u32,
    ok: bool,
    error: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE alert_outbox SET status = $2, attempts = $3, error = $4, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(if ok { "ok" } else { "failed" })
    .bind(i32::try_from(attempts).unwrap_or(i32::MAX))
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

/// Drops a row whose channel was switched off or removed while it waited.
pub async fn forget(pool: &PgPool, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM alert_outbox WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Writes the finished channels on the history row, as `email:ok slack:failed`.
pub async fn note_on_history(pool: &PgPool, history_id: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE alert_history h SET delivery = s.d
           FROM (SELECT coalesce(string_agg(channel || ':' || status, ' ' ORDER BY id), '') AS d
                   FROM alert_outbox WHERE history_id = $1 AND status <> 'pending') s
          WHERE h.id = $1 AND h.delivery IS DISTINCT FROM s.d",
    )
    .bind(history_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// How one channel of a notice ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    pub channel: String,
    pub ok: bool,
    pub error: String,
}

/// A notice with finished channels that is not in the audit log yet.
#[derive(Debug, Clone)]
pub struct Unreported {
    pub notice: Uuid,
    pub history_id: Option<i64>,
    pub event: String,
    pub metric: String,
    /// No channel is still waiting.
    pub done: bool,
    /// The finished channels.
    pub ended: Vec<Ended>,
}

/// Read from the stored rows, so a report that failed, or that a stop of the panel cut
/// short, is found again.
pub async fn unreported(pool: &PgPool) -> Result<Vec<Unreported>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT notice, history_id, event, metric, channel, status, error,
                NOT EXISTS (SELECT 1 FROM alert_outbox p
                             WHERE p.notice = o.notice AND p.status = 'pending') AS done
           FROM alert_outbox o
          WHERE NOT audited AND status <> 'pending'
          ORDER BY notice, id",
    )
    .fetch_all(pool)
    .await?;
    let mut out: Vec<Unreported> = Vec::new();
    for r in &rows {
        let notice: Uuid = r.try_get("notice")?;
        if out.last().is_none_or(|u| u.notice != notice) {
            out.push(Unreported {
                notice,
                history_id: r.try_get("history_id")?,
                event: r.try_get("event")?,
                metric: r.try_get("metric")?,
                done: r.try_get("done")?,
                ended: Vec::new(),
            });
        }
        if let Some(u) = out.last_mut() {
            u.ended.push(Ended {
                channel: r.try_get("channel")?,
                ok: r.try_get::<String, _>("status")? == "ok",
                error: r.try_get("error")?,
            });
        }
    }
    Ok(out)
}

/// Marks a notice as audited. Run it in the same transaction as the audit row.
pub async fn mark_audited<'e>(
    db: impl sqlx::PgExecutor<'e>,
    notice: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE alert_outbox SET audited = true WHERE notice = $1")
        .bind(notice)
        .execute(db)
        .await?;
    Ok(())
}

/// A notification that was given up on, for the Alerts page.
#[derive(Debug, Clone)]
pub struct Failed {
    /// Unix seconds of the event.
    pub at: i64,
    pub channel: String,
    pub event: String,
    pub metric: String,
    pub label: String,
    pub error: String,
}

/// What was given up on in the last week, newest first.
/// shortcut: the newest 200 only, add pages if a week can hold more.
pub async fn recent_failures(pool: &PgPool) -> Result<Vec<Failed>, sqlx::Error> {
    sqlx::query(
        "SELECT at, channel, event, metric, label, error FROM alert_outbox
          WHERE status = 'failed' AND updated_at > now() - interval '7 days'
          ORDER BY id DESC LIMIT 200",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok(Failed {
            at: r.try_get("at")?,
            channel: r.try_get("channel")?,
            event: r.try_get("event")?,
            metric: r.try_get("metric")?,
            label: r.try_get("label")?,
            error: r.try_get("error")?,
        })
    })
    .collect()
}

/// Removes finished rows older than 30 days.
pub async fn prune(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM alert_outbox WHERE status <> 'pending' AND updated_at < now() - interval '30 days'",
    )
    .execute(pool)
    .await?;
    Ok(())
}
