//! The OIDC settings and the email link on users, in Postgres. Placeholders only. The
//! client secret is sealed with the panel key and bound to a fixed label.

use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::Settings;
use super::rules::{DomainRule, Existing, GroupRule, Rules};
use crate::audit::{AuditEvent, Outcome};
use crate::auth::crypto::SecretBox;
use crate::role::Role;
use crate::secret::Secret;

pub(crate) const SECRET_AAD: &[u8] = b"oidc.client_secret";

/// Everything the settings page shows. The client secret is deliberately not here.
#[derive(Debug, Clone)]
pub struct Stored {
    pub enabled: bool,
    pub issuer: String,
    pub client_id: String,
    pub scopes: String,
    pub groups_claim: String,
    pub default_role: Role,
    pub domains: Vec<DomainRule>,
    pub groups: Vec<GroupRule>,
    pub sync_roles: bool,
}

impl Stored {
    pub fn rules(&self) -> Rules {
        Rules {
            domains: self.domains.clone(),
            groups: self.groups.clone(),
            default_role: self.default_role,
        }
    }
}

/// The settings plus the opened client secret, for one login.
pub struct Login {
    pub stored: Stored,
    pub client_secret: Secret,
}

#[derive(Debug, thiserror::Error)]
pub enum SaveError {
    #[error("no client secret is stored yet")]
    NoSecret,
    #[error("secret could not be sealed")]
    Seal,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

fn role_col(r: &sqlx::postgres::PgRow, col: &str) -> Result<Role, sqlx::Error> {
    let s: String = r.try_get(col)?;
    Role::parse(&s).ok_or_else(|| sqlx::Error::Decode("unknown role".into()))
}

pub async fn load(pool: &PgPool) -> Result<Option<Stored>, sqlx::Error> {
    let Some(r) = sqlx::query(
        "SELECT enabled, issuer, client_id, scopes, groups_claim, default_role,
                sync_roles
           FROM oidc_settings WHERE singleton",
    )
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(stored_from(pool, &r).await?))
}

/// The settings row plus the domain and group rules around it.
async fn stored_from(pool: &PgPool, r: &sqlx::postgres::PgRow) -> Result<Stored, sqlx::Error> {
    let domains = sqlx::query("SELECT domain, auto_join FROM oidc_domains ORDER BY domain")
        .fetch_all(pool)
        .await?
        .iter()
        .map(|d| {
            Ok(DomainRule {
                domain: d.try_get("domain")?,
                auto_join: d.try_get("auto_join")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    let groups = sqlx::query("SELECT group_name, role FROM oidc_group_roles ORDER BY group_name")
        .fetch_all(pool)
        .await?
        .iter()
        .map(|g| {
            Ok(GroupRule {
                group: g.try_get("group_name")?,
                role: role_col(g, "role")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok(Stored {
        enabled: r.try_get("enabled")?,
        issuer: r.try_get("issuer")?,
        client_id: r.try_get("client_id")?,
        scopes: r.try_get("scopes")?,
        groups_claim: r.try_get("groups_claim")?,
        default_role: role_col(r, "default_role")?,
        domains,
        groups,
        sync_roles: r.try_get("sync_roles")?,
    })
}

/// True when the login button should show: settings exist and are switched on.
pub async fn is_enabled(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE((SELECT enabled FROM oidc_settings WHERE singleton), false)",
    )
    .fetch_one(pool)
    .await
}

/// The settings with the client secret opened, only when sign-in is switched on. A secret
/// that cannot be opened counts as "not configured".
pub async fn load_login(pool: &PgPool, vault: &SecretBox) -> Result<Option<Login>, sqlx::Error> {
    // One row holds issuer, client id and sealed secret, so a settings change in between
    // cannot pair a new secret with the old issuer.
    let Some(r) = sqlx::query(
        "SELECT enabled, issuer, client_id, scopes, groups_claim, default_role, client_secret_enc,
                sync_roles
           FROM oidc_settings WHERE singleton AND enabled",
    )
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    let sealed: Vec<u8> = r.try_get("client_secret_enc")?;
    let stored = stored_from(pool, &r).await?;
    let Ok(raw) = vault.open(&sealed, SECRET_AAD) else {
        tracing::error!("the OIDC client secret could not be decrypted");
        return Ok(None);
    };
    let Ok(text) = String::from_utf8(raw) else {
        return Ok(None);
    };
    Ok(Some(Login {
        stored,
        client_secret: Secret::new(text),
    }))
}

/// Saves everything in one transaction. `client_secret: None` keeps the stored secret.
pub async fn save(pool: &PgPool, vault: &SecretBox, s: &Settings) -> Result<(), SaveError> {
    let mut tx = pool.begin().await?;
    let common = |sql: &'static str| sqlx::query(sql);
    let n = match &s.client_secret {
        Some(secret) => {
            let sealed = vault
                .seal(secret.as_bytes(), SECRET_AAD)
                .map_err(|_| SaveError::Seal)?;
            common(
                "INSERT INTO oidc_settings (singleton, enabled, issuer, client_id, client_secret_enc,
                                            scopes, groups_claim, default_role, sync_roles)
                 VALUES (true, $1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (singleton) DO UPDATE SET
                   enabled = $1, issuer = $2, client_id = $3, client_secret_enc = $4,
                   scopes = $5, groups_claim = $6, default_role = $7, sync_roles = $8,
                   updated_at = now()",
            )
            .bind(s.enabled)
            .bind(&s.issuer)
            .bind(&s.client_id)
            .bind(sealed)
            .bind(&s.scopes)
            .bind(&s.groups_claim)
            .bind(s.default_role.as_str())
            .bind(s.sync_roles)
            .execute(&mut *tx)
            .await?
            .rows_affected()
        }
        None => common(
            "UPDATE oidc_settings SET enabled = $1, issuer = $2, client_id = $3, scopes = $4,
                        groups_claim = $5, default_role = $6, sync_roles = $7,
                        updated_at = now()
                  WHERE singleton",
        )
        .bind(s.enabled)
        .bind(&s.issuer)
        .bind(&s.client_id)
        .bind(&s.scopes)
        .bind(&s.groups_claim)
        .bind(s.default_role.as_str())
        .bind(s.sync_roles)
        .execute(&mut *tx)
        .await?
        .rows_affected(),
    };
    if n != 1 {
        return Err(SaveError::NoSecret);
    }
    sqlx::query("DELETE FROM oidc_domains")
        .execute(&mut *tx)
        .await?;
    for d in &s.domains {
        sqlx::query("INSERT INTO oidc_domains (domain, auto_join) VALUES ($1, $2)")
            .bind(&d.domain)
            .bind(d.auto_join)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM oidc_group_roles")
        .execute(&mut *tx)
        .await?;
    for g in &s.groups {
        sqlx::query("INSERT INTO oidc_group_roles (group_name, role) VALUES ($1, $2)")
            .bind(&g.group)
            .bind(g.role.as_str())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Sets the role that a company sign-in's groups give, in one transaction with the end of
/// the user's sessions and the audit row. It decides under the user's row lock and only while
/// the setting is still on and the account is enabled, not the Owner's and still linked to
/// `email`. Returns the role the user holds now (`None` if this sign-in may not decide it)
/// and, when it was changed, the one held before.
pub async fn sync_role(
    pool: &PgPool,
    id: Uuid,
    email: &str,
    (issuer, subject): (&str, &str),
    role: Role,
    action: &str,
) -> Result<Option<(Role, Option<Role>)>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Held to the commit, so turning the setting off waits for this write or prevents it.
    let on: Option<bool> =
        sqlx::query_scalar("SELECT sync_roles FROM oidc_settings WHERE sync_roles FOR SHARE")
            .fetch_optional(&mut *tx)
            .await?;
    if on.is_none() {
        return Ok(None);
    }
    let current: Option<String> = sqlx::query_scalar(
        "SELECT role FROM users
         WHERE id = $1 AND email = $2 AND oidc_issuer = $3 AND oidc_subject = $4
           AND role <> 'owner' AND disabled_at IS NULL
         FOR UPDATE",
    )
    .bind(id)
    .bind(email)
    .bind(issuer)
    .bind(subject)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(old) = current.and_then(|r| Role::parse(&r)) else {
        return Ok(None);
    };
    if old == role || role == Role::Owner {
        return Ok(Some((old, None)));
    }
    sqlx::query("UPDATE users SET role = $2 WHERE id = $1")
        .bind(id)
        .bind(role.as_str())
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let ev = AuditEvent {
        actor_kind: "user",
        actor_id: id.to_string(),
        actor_role: Some(role),
        action: action.to_owned(),
        resource: format!("user:{id}"),
        outcome: Outcome::Success,
        detail: serde_json::json!({ "from": old.as_str(), "role": role.as_str(), "source": "oidc" }),
    };
    crate::audit::append(&mut *tx, &ev).await?;
    tx.commit().await?;
    Ok(Some((role, Some(old))))
}

pub async fn find_user_by_email(
    pool: &PgPool,
    email: &str,
) -> Result<Option<Existing>, sqlx::Error> {
    let Some(r) = sqlx::query(
        "SELECT id, role, disabled_at IS NOT NULL AS disabled FROM users WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(Existing {
        id: r.try_get("id")?,
        role: role_col(&r, "role")?,
        disabled: r.try_get("disabled")?,
    }))
}

/// Ties the account to the provider's subject on its first company sign-in and checks it on
/// later ones: false means the address now belongs to someone else at the provider. A link
/// made under another issuer is replaced, never compared. One statement, so two first
/// sign-ins cannot both win.
pub async fn link_subject(
    pool: &PgPool,
    id: Uuid,
    issuer: &str,
    subject: &str,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE users SET oidc_issuer = $2, oidc_subject = $3 \
         WHERE id = $1 AND (oidc_issuer IS DISTINCT FROM $2 OR oidc_subject = $3)",
    )
    .bind(id)
    .bind(issuer)
    .bind(subject)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// `local-xxxxxx`: the sanitised local part plus six hex digits of the address hash, so two
/// people with the same local part get different names. Always a valid username.
pub fn username_for(email: &str) -> String {
    let local = email.split('@').next().unwrap_or("");
    let clean: String = local
        .chars()
        .map(|c| match c.to_ascii_lowercase() {
            c @ ('a'..='z' | '0'..='9' | '.' | '_' | '-') => c,
            _ => '-',
        })
        .take(40)
        .collect();
    let h = Sha256::digest(email.as_bytes());
    format!("{clean}-{:02x}{:02x}{:02x}", h[0], h[1], h[2])
}

/// Creates a user that has no password (the stored hash is not a valid hash, as for the
/// demo user) and no second factor of its own. Returns None when the email or the name is
/// taken. The role can never be Owner: refused here, and the one-owner index backs it up.
pub async fn create_user(
    pool: &PgPool,
    email: &str,
    role: Role,
) -> Result<Option<Uuid>, sqlx::Error> {
    if role == Role::Owner {
        return Err(sqlx::Error::Protocol("OIDC never creates an owner".into()));
    }
    sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role, email) VALUES ($1, '!', $2, $3)
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(username_for(email))
    .bind(role.as_str())
    .bind(email)
    .fetch_optional(pool)
    .await
}

/// Sets or clears the email of a non-owner user and forgets the provider subject, so saving
/// the address again lets the next company sign-in link afresh. False when no such user exists or the
/// address belongs to someone else.
pub async fn set_user_email(
    pool: &PgPool,
    id: Uuid,
    email: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let r = sqlx::query(
        "UPDATE users SET email = $2, oidc_issuer = NULL, oidc_subject = NULL \
         WHERE id = $1 AND role <> 'owner'",
    )
    .bind(id)
    .bind(email)
    .execute(pool)
    .await;
    match r {
        Ok(done) => Ok(done.rows_affected() == 1),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::normalize_username;

    #[test]
    fn generated_usernames_are_valid_and_differ_per_address() {
        for e in [
            "ann@corp.example",
            "A+B@corp.example",
            "x@corp.example",
            "ü@corp.example",
        ] {
            assert!(normalize_username(&username_for(e)).is_ok(), "{e}");
        }
        assert_ne!(username_for("ann@a.example"), username_for("ann@b.example"));
        assert_eq!(username_for("ann@a.example"), username_for("ann@a.example"));
    }

    #[test]
    fn a_long_local_part_still_fits_the_username_limit() {
        let e = format!("{}@corp.example", "a".repeat(64));
        assert!(username_for(&e).len() <= 64);
    }
}
