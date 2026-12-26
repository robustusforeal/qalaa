//! The sealed DNS provider token and the records the panel created, in Postgres.
//! Placeholders only.

use std::collections::HashSet;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::auth::crypto::SecretBox;
use crate::secret::Secret;

pub(crate) const TOKEN_AAD: &[u8] = b"dns.api_token";

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("the DNS token could not be sealed or opened")]
    Crypto,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// A record the panel created, with the value it wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    pub zone_id: String,
    pub record_id: String,
    pub kind: String,
    pub content: String,
}

pub async fn save_token(
    pool: &PgPool,
    vault: &SecretBox,
    token: &Secret,
) -> Result<(), TokenError> {
    let sealed = vault
        .seal(token.expose().as_bytes(), TOKEN_AAD)
        .map_err(|_| TokenError::Crypto)?;
    sqlx::query(
        "INSERT INTO dns_provider (singleton, token_enc) VALUES (true, $1)
         ON CONFLICT (singleton) DO UPDATE SET token_enc = $1, updated_at = now()",
    )
    .bind(sealed)
    .execute(pool)
    .await?;
    Ok(())
}

/// False when there was none.
pub async fn remove_token(pool: &PgPool) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM dns_provider WHERE singleton")
        .execute(pool)
        .await?
        .rows_affected()
        == 1)
}

pub async fn has_token(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM dns_provider WHERE singleton)")
        .fetch_one(pool)
        .await
}

pub async fn load_token(pool: &PgPool, vault: &SecretBox) -> Result<Option<Secret>, TokenError> {
    let Some(r) = sqlx::query("SELECT token_enc FROM dns_provider WHERE singleton")
        .fetch_optional(pool)
        .await?
    else {
        return Ok(None);
    };
    let sealed: Vec<u8> = r.try_get("token_enc")?;
    let raw = vault
        .open(&sealed, TOKEN_AAD)
        .map_err(|_| TokenError::Crypto)?;
    let text = String::from_utf8(raw).map_err(|_| TokenError::Crypto)?;
    Ok(Some(Secret::new(text)))
}

pub async fn remember(pool: &PgPool, domain: Uuid, c: &Created) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO dns_records (domain_id, zone_id, record_id, record_type, content)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(domain)
    .bind(&c.zone_id)
    .bind(&c.record_id)
    .bind(&c.kind)
    .bind(&c.content)
    .execute(pool)
    .await?;
    Ok(())
}

/// The record created for a domain of `app`.
pub async fn record_of(
    pool: &PgPool,
    app: Uuid,
    domain: Uuid,
) -> Result<Option<Created>, sqlx::Error> {
    sqlx::query(
        "SELECT r.zone_id, r.record_id, r.record_type, r.content
           FROM dns_records r JOIN domains d ON d.id = r.domain_id
          WHERE d.id = $1 AND d.app_id = $2",
    )
    .bind(domain)
    .bind(app)
    .fetch_optional(pool)
    .await?
    .map(|r| {
        Ok(Created {
            zone_id: r.try_get("zone_id")?,
            record_id: r.try_get("record_id")?,
            kind: r.try_get("record_type")?,
            content: r.try_get("content")?,
        })
    })
    .transpose()
}

/// The domains of `app` whose record the panel created, with what was written, by name.
pub async fn records_of(
    pool: &PgPool,
    app: Uuid,
) -> Result<Vec<(Uuid, String, Created)>, sqlx::Error> {
    sqlx::query(
        "SELECT d.id, d.hostname, r.zone_id, r.record_id, r.record_type, r.content
           FROM dns_records r JOIN domains d ON d.id = r.domain_id
          WHERE d.app_id = $1 ORDER BY d.hostname",
    )
    .bind(app)
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|r| {
        let created = Created {
            zone_id: r.try_get("zone_id")?,
            record_id: r.try_get("record_id")?,
            kind: r.try_get("record_type")?,
            content: r.try_get("content")?,
        };
        Ok((r.try_get("id")?, r.try_get("hostname")?, created))
    })
    .collect()
}

/// The domains of `app` whose record the panel created.
pub async fn domains_with_record(pool: &PgPool, app: Uuid) -> Result<HashSet<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT r.domain_id FROM dns_records r JOIN domains d ON d.id = r.domain_id
          WHERE d.app_id = $1",
    )
    .bind(app)
    .fetch_all(pool)
    .await
    .map(|ids: Vec<Uuid>| ids.into_iter().collect())
}
