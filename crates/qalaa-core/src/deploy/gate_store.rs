//! Persistence for the deploy rules and the deploys waiting for approval. All queries use
//! placeholders. Times cross the database boundary as unix seconds.

use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use crate::deploy::gate::{Policy, may_approve};

pub async fn get_policy(pool: &PgPool, app: Uuid) -> Result<Policy, sqlx::Error> {
    let row = sqlx::query(
        "SELECT require_approval, approval_hours, freeze_days, freeze_start, freeze_end
           FROM deploy_policies WHERE app_id = $1",
    )
    .bind(app)
    .fetch_optional(pool)
    .await?;
    let Some(r) = row else {
        return Ok(Policy::default());
    };
    let (hours, days, start, end): (i32, i16, i16, i16) = (
        r.try_get("approval_hours")?,
        r.try_get("freeze_days")?,
        r.try_get("freeze_start")?,
        r.try_get("freeze_end")?,
    );
    let decode = |e| sqlx::Error::Decode(Box::new(e));
    Ok(Policy {
        require_approval: r.try_get("require_approval")?,
        approval_hours: u32::try_from(hours).map_err(decode)?,
        freeze_days: u8::try_from(days).map_err(decode)?,
        freeze_start: u16::try_from(start).map_err(decode)?,
        freeze_end: u16::try_from(end).map_err(decode)?,
    })
}

/// False when the app does not exist. The values were validated by the caller.
pub async fn set_policy(pool: &PgPool, app: Uuid, p: &Policy) -> Result<bool, sqlx::Error> {
    let saved = sqlx::query(
        "INSERT INTO deploy_policies
             (app_id, require_approval, approval_hours, freeze_days, freeze_start, freeze_end)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (app_id) DO UPDATE SET require_approval = $2, approval_hours = $3,
             freeze_days = $4, freeze_start = $5, freeze_end = $6",
    )
    .bind(app)
    .bind(p.require_approval)
    .bind(i32::try_from(p.approval_hours).unwrap_or(24))
    .bind(i16::from(p.freeze_days))
    .bind(i16::try_from(p.freeze_start).unwrap_or(0))
    .bind(i16::try_from(p.freeze_end).unwrap_or(0))
    .execute(pool)
    .await;
    match saved {
        Ok(_) => Ok(true),
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_foreign_key_violation()) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    pub id: Uuid,
    pub app_id: Uuid,
    pub digest: String,
    pub requested_by: Uuid,
    pub requested_by_name: String,
    pub override_freeze: bool,
    pub status: String,
    /// The idempotency key of the request that asked, so a retry of it finds the deploy.
    pub idempotency_key: String,
    pub created_at: i64,
    pub expires_at: i64,
}

const COLS: &str = "a.id, a.app_id, a.digest, a.requested_by, a.override_freeze, a.status, \
     a.idempotency_key, (a.expires_at <= now()) AS stale, \
     COALESCE((SELECT u.username FROM users u WHERE u.id = a.requested_by), '') AS name, \
     extract(epoch from a.created_at)::bigint AS created, \
     extract(epoch from a.expires_at)::bigint AS expires";

fn approval_of(r: &PgRow) -> Result<Approval, sqlx::Error> {
    Ok(Approval {
        id: r.try_get("id")?,
        app_id: r.try_get("app_id")?,
        digest: r.try_get("digest")?,
        requested_by: r.try_get("requested_by")?,
        requested_by_name: r.try_get("name")?,
        override_freeze: r.try_get("override_freeze")?,
        status: r.try_get("status")?,
        idempotency_key: r.try_get("idempotency_key")?,
        created_at: r.try_get("created")?,
        expires_at: r.try_get("expires")?,
    })
}

/// Marks requests that waited too long as expired.
pub async fn expire_stale(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE deploy_approvals SET status = 'expired', decided_at = now()
          WHERE status = 'pending' AND expires_at <= now()",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

#[derive(Debug, PartialEq, Eq)]
pub enum Requested {
    /// A new request is waiting.
    New(Uuid),
    /// The app already has one waiting for the same digest: nothing new is made.
    Existing(Uuid),
    /// The app already has one waiting for another digest: it is not replaced, so one
    /// request is never taken for another.
    Different(Uuid),
}

/// How often the insert is tried again when the request it collided with was decided
/// before it could be read.
const REQUEST_TRIES: u32 = 3;

pub async fn request(
    pool: &PgPool,
    app: Uuid,
    digest: &str,
    by: Uuid,
    hours: u32,
    override_freeze: bool,
    key: &str,
) -> Result<Requested, sqlx::Error> {
    for _ in 0..REQUEST_TRIES {
        expire_stale(pool).await?;
        let id = Uuid::new_v4();
        let made = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO deploy_approvals
                 (id, app_id, digest, requested_by, override_freeze, idempotency_key, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(hours => $7))
             ON CONFLICT DO NOTHING RETURNING id",
        )
        .bind(id)
        .bind(app)
        .bind(digest)
        .bind(by)
        .bind(override_freeze)
        .bind(key)
        .bind(i32::try_from(hours).unwrap_or(24))
        .fetch_optional(pool)
        .await?;
        if let Some(id) = made {
            return Ok(Requested::New(id));
        }
        let open: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT id, digest FROM deploy_approvals WHERE app_id = $1 AND status = 'pending'",
        )
        .bind(app)
        .fetch_optional(pool)
        .await?;
        // None: it was decided meanwhile, so the next try can insert.
        if let Some((open, d)) = open {
            if d != digest {
                return Ok(Requested::Different(open));
            }
            // An Owner who asks again during a freeze adds the override to the waiting
            // request (it is only ever true for an Owner). Nothing else about it changes.
            if override_freeze {
                let stored = sqlx::query(
                    "UPDATE deploy_approvals SET override_freeze = true
                      WHERE id = $1 AND status = 'pending' AND expires_at > now()",
                )
                .bind(open)
                .execute(pool)
                .await?
                .rows_affected();
                // Decided or run out meanwhile: the override was not stored, so ask again from
                // the start (the sweep expires it, and the next try inserts a live request).
                if stored == 0 {
                    continue;
                }
            }
            return Ok(Requested::Existing(open));
        }
    }
    Err(sqlx::Error::RowNotFound)
}

/// The open request of an app, if any.
pub async fn pending_for(pool: &PgPool, app: Uuid) -> Result<Option<Approval>, sqlx::Error> {
    expire_stale(pool).await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM deploy_approvals a WHERE a.app_id = $1 AND a.status = 'pending'"
    )))
    .bind(app)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(approval_of)
    .transpose()
}

pub async fn get(pool: &PgPool, id: Uuid) -> Result<Option<Approval>, sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM deploy_approvals a WHERE a.id = $1"
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .as_ref()
    .map(approval_of)
    .transpose()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decided {
    /// The request now has the asked status.
    Done(Approval),
    /// No such request for this app.
    Missing,
    /// Already approved, refused or expired.
    NotPending,
    /// The approver is the person who asked.
    Own,
}

/// Approves or refuses a request. Approving also needs a second person; refusing does not,
/// so the requester can withdraw. The check and the change are one statement-pair under a
/// row lock, so two clicks decide once.
pub async fn decide(
    pool: &PgPool,
    id: Uuid,
    app: Uuid,
    by: Uuid,
    approve: bool,
) -> Result<Decided, sqlx::Error> {
    expire_stale(pool).await?;
    let mut tx = pool.begin().await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM deploy_approvals a WHERE a.id = $1 AND a.app_id = $2 FOR UPDATE"
    )))
    .bind(id)
    .bind(app)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(Decided::Missing);
    };
    let mut found = approval_of(&row)?;
    if found.status != "pending" {
        return Ok(Decided::NotPending);
    }
    // The deadline is read under the lock, so a request that ran out while this waited for a
    // connection or the lock is never approved.
    if row.try_get::<bool, _>("stale")? {
        sqlx::query(
            "UPDATE deploy_approvals SET status = 'expired', decided_at = now() WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(Decided::NotPending);
    }
    if approve && !may_approve(found.requested_by, by) {
        return Ok(Decided::Own);
    }
    let status = if approve { "approved" } else { "refused" };
    sqlx::query(
        "UPDATE deploy_approvals SET status = $2, decided_by = $3, decided_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    found.status = status.to_owned();
    Ok(Decided::Done(found))
}
