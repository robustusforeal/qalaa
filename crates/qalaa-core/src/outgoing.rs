//! Outgoing webhooks: other systems react to panel events. The Owner picks an address and
//! the events; each event is posted as signed JSON (the signature scheme, the address check
//! and the connection rules are the alert webhook's, see `monitor::webhook`).
//!
//! A delivery has its own id, kept in the row and sent in the `X-Qalaa-Delivery` header, and
//! it is the same on every retry and on "send again", so a receiver can drop a repeat. The
//! secret of each webhook is stored sealed, bound to the webhook's id.

use std::time::Duration;

use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::auth::AuthError;
use crate::auth::crypto::SecretBox;

/// The events a webhook may subscribe to. The name is also the translation key suffix
/// (`hooks.event.<name>`).
pub const DEPLOY_STARTED: &str = "deploy.started";
pub const DEPLOY_FINISHED: &str = "deploy.finished";
pub const DEPLOY_FAILED: &str = "deploy.failed";
pub const DEPLOY_AUTO_ROLLBACK: &str = "deploy.auto_rollback";
pub const BACKUP_FAILED: &str = "backup.failed";
pub const BUILD_FAILED: &str = "build.failed";
pub const MONITOR_DOWN: &str = "monitor.down";
pub const MONITOR_UP: &str = "monitor.up";

pub const EVENTS: &[&str] = &[
    DEPLOY_STARTED,
    DEPLOY_FINISHED,
    DEPLOY_FAILED,
    DEPLOY_AUTO_ROLLBACK,
    BACKUP_FAILED,
    BUILD_FAILED,
    MONITOR_DOWN,
    MONITOR_UP,
];

/// More webhooks than this are refused: every event fans out to each of them.
pub const MAX_HOOKS: i64 = 10;
/// One first try and two retries.
pub const MAX_ATTEMPTS: u32 = 3;
/// A delivery still "pending" after this long was cut short by a restart.
const STALE_SECS: i32 = 15 * 60;
/// The most a body may hold (the table checks it too).
const MAX_BODY: usize = 8192;

/// How long to wait after attempt number `done` (1-based) failed. `None` after the last.
pub fn backoff(done: u32) -> Option<Duration> {
    match done {
        1 => Some(Duration::from_secs(30)),
        2 => Some(Duration::from_secs(300)),
        _ => None,
    }
}

/// Whether another try can help. No answer at all (`None`) and a busy or failing receiver can
/// recover; any other 4xx is the receiver refusing this payload and retrying will not change it.
pub fn retryable(status: Option<u16>) -> bool {
    match status {
        None => true,
        Some(c) => c == 408 || c == 425 || c == 429 || c >= 500,
    }
}

/// The chosen events, each once and only known ones, or `None` when nothing valid was chosen.
pub fn parse_events<S: AsRef<str>>(chosen: &[S]) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for c in chosen {
        let c = c.as_ref().trim();
        if !EVENTS.contains(&c) {
            return None;
        }
        if !out.iter().any(|o| o == c) {
            out.push(c.to_owned());
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The JSON a receiver gets. `resource` and `data` say what happened and to what; neither
/// holds secrets (they come from audit rows, which never do).
pub fn body(
    event: &str,
    delivery: Uuid,
    at: i64,
    resource: &str,
    outcome: &str,
    data: &Value,
) -> String {
    let full = serde_json::json!({
        "event": event,
        "delivery": delivery,
        "at": at,
        "resource": resource,
        "outcome": outcome,
        "data": data,
    })
    .to_string();
    if full.len() <= MAX_BODY {
        return full;
    }
    serde_json::json!({
        "event": event, "delivery": delivery, "at": at,
        "resource": resource.chars().take(200).collect::<String>(),
        "outcome": outcome, "data": Value::Null,
    })
    .to_string()
}

pub(crate) fn aad(id: Uuid) -> Vec<u8> {
    format!("outgoing-webhook:{id}").into_bytes()
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("secret: {0}")]
    Seal(#[from] AuthError),
}

/// What a page may show: never the secret.
#[derive(Debug, Clone)]
pub struct HookView {
    pub id: Uuid,
    pub url: String,
    pub events: Vec<String>,
}

/// A webhook with its secret opened. Only the delivery code reads this.
pub struct HookConfig {
    pub id: Uuid,
    pub url: String,
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for HookConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookConfig")
            .field("id", &self.id)
            .field("url", &"<redacted>")
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Saves a webhook. False when there are already `MAX_HOOKS`.
pub async fn add(
    pool: &PgPool,
    vault: &SecretBox,
    id: Uuid,
    url: &str,
    events: &[String],
    secret: &[u8],
) -> Result<bool, StoreError> {
    let sealed = vault.seal(secret, &aad(id))?;
    // The count and the insert are one step under a lock, so two requests cannot both
    // see nine and both add.
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('outgoing_webhooks'))")
        .execute(&mut *tx)
        .await?;
    let done = sqlx::query(
        "INSERT INTO outgoing_webhooks (id, url, secret_enc, events)
         SELECT $1, $2, $3, $4 WHERE (SELECT count(*) FROM outgoing_webhooks) < $5",
    )
    .bind(id)
    .bind(url)
    .bind(sealed)
    .bind(events)
    .bind(MAX_HOOKS)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(done == 1)
}

pub async fn list(pool: &PgPool) -> Result<Vec<HookView>, sqlx::Error> {
    let rows = sqlx::query("SELECT id, url, events FROM outgoing_webhooks ORDER BY created_at, id")
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|r| {
            Ok(HookView {
                id: r.try_get("id")?,
                url: r.try_get("url")?,
                events: r.try_get("events")?,
            })
        })
        .collect()
}

/// Changes the events and, when one is given, the address. The secret and the history stay,
/// and finished deliveries keep showing the address they went to. A pending one goes to the
/// new address.
pub async fn update(
    pool: &PgPool,
    id: Uuid,
    url: Option<&str>,
    events: &[String],
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "UPDATE webhook_deliveries d SET sent_url = w.url FROM outgoing_webhooks w
         WHERE w.id = $1 AND d.webhook_id = w.id AND d.sent_url IS NULL
           AND d.status <> 'pending' AND w.url <> $2",
    )
    .bind(id)
    .bind(url)
    .execute(&mut *tx)
    .await?;
    let found = sqlx::query(
        "UPDATE outgoing_webhooks SET url = coalesce($2, url), events = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(url)
    .bind(events)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    tx.commit().await?;
    Ok(found)
}

/// Removes the webhook and, with it, its delivery history.
pub async fn delete(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM outgoing_webhooks WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await?
        .rows_affected()
        == 1)
}

fn open(vault: &SecretBox, r: &sqlx::postgres::PgRow) -> Result<HookConfig, StoreError> {
    let id: Uuid = r.try_get("id")?;
    let sealed: Vec<u8> = r.try_get("secret_enc")?;
    Ok(HookConfig {
        id,
        url: r.try_get("url")?,
        secret: vault.open(&sealed, &aad(id))?,
    })
}

/// The webhooks that listen to `event`.
pub async fn subscribers(
    pool: &PgPool,
    vault: &SecretBox,
    event: &str,
) -> Result<Vec<HookConfig>, StoreError> {
    let rows =
        sqlx::query("SELECT id, url, secret_enc FROM outgoing_webhooks WHERE $1 = ANY(events)")
            .bind(event)
            .fetch_all(pool)
            .await?;
    rows.iter().map(|r| open(vault, r)).collect()
}

pub async fn config(
    pool: &PgPool,
    vault: &SecretBox,
    id: Uuid,
) -> Result<Option<HookConfig>, StoreError> {
    let row = sqlx::query("SELECT id, url, secret_enc FROM outgoing_webhooks WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    row.map(|r| open(vault, &r)).transpose()
}

// ---- deliveries ------------------------------------------------------------

/// One delivery to run: what to post and where it stands.
#[derive(Debug, Clone)]
pub struct Job {
    pub id: Uuid,
    pub webhook: Uuid,
    pub event: String,
    pub body: String,
}

pub async fn create_delivery(
    pool: &PgPool,
    id: Uuid,
    webhook: Uuid,
    event: &str,
    body: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO webhook_deliveries (id, webhook_id, event, body) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(webhook)
    .bind(event)
    .bind(body)
    .execute(pool)
    .await?;
    Ok(())
}

/// Writes the result of one attempt. `status` is `pending` while retries remain.
pub async fn record_attempt(
    pool: &PgPool,
    id: Uuid,
    attempts: u32,
    status: &str,
    code: Option<u16>,
    error: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE webhook_deliveries
         SET attempts = $2, status = $3, last_code = $4, last_error = $5, updated_at = now()
         WHERE id = $1",
    )
    .bind(id)
    .bind(i32::try_from(attempts).unwrap_or(i32::MAX))
    .bind(status)
    .bind(code.map(i32::from))
    .bind(error)
    .execute(pool)
    .await?;
    Ok(())
}

/// The deliveries a stop of the panel cut short, each with the tries it already had. Call
/// once, before anything can create a delivery, so none is run twice. One older than a day
/// is ended as failed instead: news that old is for the Owner to send again, or not.
pub async fn claim_pending(pool: &PgPool) -> Result<Vec<(Job, u32)>, sqlx::Error> {
    sqlx::query(
        "UPDATE webhook_deliveries
         SET status = 'failed', last_error = 'not sent before the panel stopped',
             updated_at = now()
         WHERE status = 'pending' AND created_at < now() - interval '1 day'",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "UPDATE webhook_deliveries SET updated_at = now() WHERE status = 'pending'
         RETURNING id, webhook_id, event, body, attempts",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        let job = Job {
            id: r.try_get("id")?,
            webhook: r.try_get("webhook_id")?,
            event: r.try_get("event")?,
            body: r.try_get("body")?,
        };
        let attempts: i32 = r.try_get("attempts")?;
        Ok((job, u32::try_from(attempts).unwrap_or(0)))
    })
    .collect()
}

/// Takes a failed delivery back to pending and returns it, or `None` when it is not failed
/// (already ok, already running, or gone). One statement, so two clicks start one run.
pub async fn begin_resend(pool: &PgPool, id: Uuid) -> Result<Option<Job>, sqlx::Error> {
    let row = sqlx::query(
        "UPDATE webhook_deliveries
         SET status = 'pending', attempts = 0, last_code = NULL, last_error = '', sent_url = NULL,
             updated_at = now()
         WHERE id = $1
           AND (status = 'failed'
                OR (status = 'pending' AND updated_at < now() - make_interval(secs => $2::float8)))
         RETURNING id, webhook_id, event, body",
    )
    .bind(id)
    .bind(f64::from(STALE_SECS))
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        Ok(Job {
            id: r.try_get("id")?,
            webhook: r.try_get("webhook_id")?,
            event: r.try_get("event")?,
            body: r.try_get("body")?,
        })
    })
    .transpose()
}

#[derive(Debug, Clone)]
pub struct DeliveryRow {
    pub id: Uuid,
    pub url: String,
    pub event: String,
    /// `pending`, `ok` or `failed`. A pending row a restart cut short reads as failed.
    pub status: String,
    pub attempts: i32,
    pub code: Option<i32>,
    pub error: String,
    /// Unix seconds of the last change.
    pub at: i64,
}

pub async fn list_deliveries(pool: &PgPool, limit: i64) -> Result<Vec<DeliveryRow>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT d.id, coalesce(d.sent_url, w.url) AS url, d.event, d.attempts, d.last_code, d.last_error,
                CASE WHEN d.status = 'pending' AND d.updated_at < now() - make_interval(secs => $2::float8)
                     THEN 'failed' ELSE d.status END AS status,
                extract(epoch FROM d.updated_at)::bigint AS at
         FROM webhook_deliveries d JOIN outgoing_webhooks w ON w.id = d.webhook_id
         ORDER BY d.created_at DESC, d.id LIMIT $1",
    )
    .bind(limit)
    .bind(f64::from(STALE_SECS))
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(DeliveryRow {
                id: r.try_get("id")?,
                url: r.try_get("url")?,
                event: r.try_get("event")?,
                status: r.try_get("status")?,
                attempts: r.try_get("attempts")?,
                code: r.try_get("last_code")?,
                error: r.try_get("last_error")?,
                at: r.try_get("at")?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wait_grows_and_stops_after_the_last_attempt() {
        assert_eq!(backoff(1), Some(Duration::from_secs(30)));
        assert_eq!(backoff(2), Some(Duration::from_secs(300)));
        assert_eq!(backoff(MAX_ATTEMPTS), None);
        assert_eq!(backoff(0), None);
        // One fewer wait than attempts: the waits sit between the attempts.
        assert_eq!(
            (1..MAX_ATTEMPTS).filter(|n| backoff(*n).is_some()).count() as u32,
            MAX_ATTEMPTS - 1
        );
    }

    #[test]
    fn only_a_receiver_that_may_recover_is_tried_again() {
        for yes in [
            None,
            Some(408),
            Some(425),
            Some(429),
            Some(500),
            Some(502),
            Some(503),
            Some(599),
        ] {
            assert!(retryable(yes), "{yes:?}");
        }
        for no in [
            Some(400),
            Some(401),
            Some(403),
            Some(404),
            Some(410),
            Some(422),
            Some(301),
            Some(200),
        ] {
            assert!(!retryable(no), "{no:?}");
        }
    }

    #[test]
    fn events_are_known_unique_and_not_empty() {
        assert_eq!(
            parse_events(&["deploy.failed", "backup.failed", "deploy.failed"]),
            Some(vec!["deploy.failed".to_owned(), "backup.failed".to_owned()])
        );
        assert_eq!(
            parse_events(&[" monitor.up "]),
            Some(vec!["monitor.up".to_owned()])
        );
        let none: [&str; 0] = [];
        assert_eq!(parse_events(&none), None, "nothing chosen");
        assert_eq!(
            parse_events(&["deploy.failed", "server.exploded"]),
            None,
            "an unknown one"
        );
        assert_eq!(parse_events(&[""]), None);
        assert_eq!(parse_events(&["DEPLOY.FAILED"]), None);
    }

    #[test]
    fn the_body_holds_what_a_receiver_needs() {
        let id = Uuid::from_u128(9);
        let b = body(
            "deploy.failed",
            id,
            1_800_000_000,
            "app:1",
            "failure",
            &serde_json::json!({"code": "health"}),
        );
        let v: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(v["event"], "deploy.failed");
        assert_eq!(v["delivery"], id.to_string());
        assert_eq!(v["at"], 1_800_000_000);
        assert_eq!(v["resource"], "app:1");
        assert_eq!(v["outcome"], "failure");
        assert_eq!(v["data"]["code"], "health");
    }

    #[test]
    fn a_huge_body_is_cut_to_what_the_table_accepts() {
        let big = serde_json::json!({ "x": "a".repeat(20_000) });
        let b = body(
            "deploy.failed",
            Uuid::nil(),
            1,
            &"r".repeat(1000),
            "failure",
            &big,
        );
        assert!(b.len() <= MAX_BODY, "{}", b.len());
        let v: Value = serde_json::from_str(&b).unwrap();
        assert!(v["data"].is_null());
        assert_eq!(v["event"], "deploy.failed");
    }

    #[test]
    fn every_event_is_translated() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for e in EVENTS {
            let k = format!("hooks.event.{e}");
            assert!(ar.contains_key(&k) && en.contains_key(&k), "{k}");
        }
    }

    #[test]
    fn a_signed_delivery_verifies_with_the_alert_webhook_scheme() {
        use crate::monitor::webhook::{sign, verify};
        let secret = crate::auth::token::random_bytes::<32>().unwrap();
        let b = body(
            "monitor.down",
            Uuid::nil(),
            5,
            "server:1",
            "failure",
            &Value::Null,
        );
        let sig = sign(&secret, 5, &b);
        assert!(verify(&secret, 5, &b, Some(&sig)));
        assert!(
            !verify(&secret, 5, &b.replace("down", "up"), Some(&sig)),
            "a changed body"
        );
        assert!(!verify(&secret, 6, &b, Some(&sig)), "a changed time");
    }
}
