//! Personal API tokens for CI/CD. A token is `qlk_` plus 43 URL-safe characters (256 bits).
//! The prefix lets secret scanners find leaked tokens. Only the SHA-256 is stored.

use sqlx::{PgPool, Row};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::auth::AuthError;
use crate::auth::scope::AppScope;
use crate::auth::token::{hash_token, new_token};
use crate::role::Role;

pub const PREFIX: &str = "qlk_";
const BODY_LEN: usize = 43;
/// Active tokens one user may hold at once.
pub const MAX_ACTIVE: i64 = 50;
/// Expiry choices offered on the page, in days. `None` is no expiry.
pub const EXPIRY_DAYS: [i32; 3] = [30, 90, 365];

pub struct Generated {
    /// Shown once, never stored.
    pub secret: String,
    pub hash: [u8; 32],
    pub hint: String,
}

pub fn generate() -> Result<Generated, AuthError> {
    let secret = format!("{PREFIX}{}", new_token()?);
    let hint = secret[secret.len() - 4..].to_owned();
    Ok(Generated {
        hash: hash_token(&secret),
        secret,
        hint,
    })
}

/// The token of an `Authorization: Bearer <token>` header value, or `None` when the
/// scheme is not Bearer or the token does not have the exact shape of one of ours.
pub fn parse_bearer(header: &str) -> Option<&str> {
    let (scheme, token) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let body = token.strip_prefix(PREFIX)?;
    let shaped = body.len() == BODY_LEN
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    shaped.then_some(token)
}

fn rank(r: Role) -> u8 {
    match r {
        Role::Viewer => 1,
        Role::Admin => 2,
        Role::Owner => 3,
    }
}

/// A token may never carry more power than the person creating it.
pub fn may_grant(creator: Role, requested: Role) -> bool {
    rank(requested) <= rank(creator)
}

/// What a token may do right now: the lower of its cap and its owner's current role, so
/// demoting a user also demotes every token that user made.
pub fn effective_role(cap: Role, owner: Role) -> Role {
    if rank(cap) <= rank(owner) { cap } else { owner }
}

/// Constant-time comparison of two token hashes.
pub fn hash_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// A token as the API sees it when it authenticates a request.
#[derive(Debug, Clone)]
pub struct AuthToken {
    pub id: Uuid,
    pub user_id: Uuid,
    pub role: Role,
    pub hash: Vec<u8>,
    pub usable: bool,
    /// The apps of the token's user, read on every call so a new limit applies at once.
    pub scope: AppScope,
}

/// Looks a token up by its hash. `usable` is false for a revoked or expired token.
pub async fn find_for_auth(
    pool: &PgPool,
    hash: &[u8; 32],
) -> Result<Option<AuthToken>, sqlx::Error> {
    let Some(r) = sqlx::query(
        "SELECT t.id, t.user_id, t.role, u.role AS user_role, u.app_limit, t.token_hash,
                (t.revoked_at IS NULL AND u.disabled_at IS NULL
                 AND (t.expires_at IS NULL OR t.expires_at > now())) AS usable
         FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = $1",
    )
    .bind(hash.as_slice())
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    let role = |col: &str| -> Result<Role, sqlx::Error> {
        let s: String = r.try_get(col)?;
        Role::parse(&s).ok_or_else(|| sqlx::Error::Decode("unknown role".into()))
    };
    Ok(Some(AuthToken {
        id: r.try_get("id")?,
        user_id: r.try_get("user_id")?,
        role: effective_role(role("role")?, role("user_role")?),
        hash: r.try_get("token_hash")?,
        usable: r.try_get("usable")?,
        scope: AppScope::from_column(r.try_get("app_limit")?),
    }))
}

/// Records a use, at most once a minute per token so reads do not turn into writes.
pub async fn touch(pool: &PgPool, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE api_tokens SET last_used_at = now()
         WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Stores a new token. `None` when the user already holds `MAX_ACTIVE` active tokens or is
/// disabled. The user row is read with `FOR SHARE`, which waits for a concurrent disable (its
/// UPDATE holds the row lock until it has revoked the tokens), so no token can slip in after.
pub async fn create(
    pool: &PgPool,
    user: Uuid,
    name: &str,
    role: Role,
    g: &Generated,
    expires_in_days: Option<i32>,
) -> Result<Option<Uuid>, sqlx::Error> {
    create_for_session(pool, user, name, role, g, expires_in_days, None).await
}

/// `create` for a request made with a panel session: nothing is stored if that session has
/// ended meanwhile, so a password reset also cuts off a token request already in flight.
pub async fn create_for_session(
    pool: &PgPool,
    user: Uuid,
    name: &str,
    role: Role,
    g: &Generated,
    expires_in_days: Option<i32>,
    session: Option<&[u8]>,
) -> Result<Option<Uuid>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Waits for a reset that holds the user row, so the insert below sees its outcome.
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR SHARE")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    let id = sqlx::query_scalar(
        "INSERT INTO api_tokens (user_id, name, role, token_hash, hint, expires_at)
         SELECT $1::uuid, $2::text, $3::text, $4::bytea, $5::text, CASE WHEN $6::int IS NULL THEN NULL
                                         ELSE now() + make_interval(days => $6::int) END
         FROM users u
         WHERE u.id = $1::uuid AND u.disabled_at IS NULL
           AND (SELECT count(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL) < $7
           AND ($8::bytea IS NULL OR EXISTS (SELECT 1 FROM sessions WHERE id_hash = $8))
         FOR SHARE OF u
         RETURNING id",
    )
    .bind(user)
    .bind(name)
    .bind(role.as_str())
    .bind(g.hash.as_slice())
    .bind(&g.hint)
    .bind(expires_in_days)
    .bind(MAX_ACTIVE)
    .bind(session)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

#[derive(Debug, Clone)]
pub struct TokenItem {
    pub id: Uuid,
    pub username: String,
    pub name: String,
    pub role: Role,
    pub hint: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
}

/// Active (not revoked) tokens, newest first; one user's, or everyone's when `only_user` is `None`.
pub async fn list(pool: &PgPool, only_user: Option<Uuid>) -> Result<Vec<TokenItem>, sqlx::Error> {
    sqlx::query(
        "SELECT t.id, u.username, t.name, t.role, t.hint,
                to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created,
                to_char(t.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS expires,
                to_char(t.last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS used
         FROM api_tokens t JOIN users u ON u.id = t.user_id
         WHERE t.revoked_at IS NULL AND ($1::uuid IS NULL OR t.user_id = $1)
         ORDER BY t.created_at DESC",
    )
    .bind(only_user)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        let role: String = r.try_get("role")?;
        Ok(TokenItem {
            id: r.try_get("id")?,
            username: r.try_get("username")?,
            name: r.try_get("name")?,
            role: Role::parse(&role).ok_or_else(|| sqlx::Error::Decode("unknown role".into()))?,
            hint: r.try_get("hint")?,
            created_at: r.try_get("created")?,
            expires_at: r.try_get("expires")?,
            last_used_at: r.try_get("used")?,
        })
    })
    .collect()
}

/// Revokes a token. With `only_user`, only that user's own token. False if nothing changed.
pub async fn revoke(pool: &PgPool, id: Uuid, only_user: Option<Uuid>) -> Result<bool, sqlx::Error> {
    let n = sqlx::query(
        "UPDATE api_tokens SET revoked_at = now()
         WHERE id = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR user_id = $2)",
    )
    .bind(id)
    .bind(only_user)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(n == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_token_has_prefix_shape_and_hash() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert!(a.secret.starts_with(PREFIX));
        assert_eq!(a.secret.len(), PREFIX.len() + BODY_LEN);
        assert_ne!(a.secret, b.secret);
        assert_eq!(a.hash, hash_token(&a.secret));
        assert_eq!(a.hint, a.secret[a.secret.len() - 4..]);
        assert!(!a.hash.is_empty() && a.hash != b.hash);
    }

    #[test]
    fn bearer_parsing_is_strict() {
        let t = generate().unwrap().secret;
        assert_eq!(parse_bearer(&format!("Bearer {t}")), Some(t.as_str()));
        assert_eq!(parse_bearer(&format!("bearer {t}")), Some(t.as_str()));
        assert_eq!(parse_bearer(&format!("Basic {t}")), None);
        assert_eq!(parse_bearer(&t), None);
        assert_eq!(parse_bearer("Bearer "), None);
        assert_eq!(parse_bearer(&format!("Bearer {t}x")), None);
        assert_eq!(parse_bearer(&format!("Bearer {t} ")), None);
        let session_like = new_token().unwrap();
        assert_eq!(parse_bearer(&format!("Bearer {session_like}")), None);
        assert_eq!(
            parse_bearer(&format!("Bearer qlk_{}", "!".repeat(BODY_LEN))),
            None
        );
    }

    #[test]
    fn a_token_never_outranks_its_creator() {
        assert!(may_grant(Role::Owner, Role::Owner));
        assert!(may_grant(Role::Owner, Role::Viewer));
        assert!(may_grant(Role::Admin, Role::Admin));
        assert!(may_grant(Role::Admin, Role::Viewer));
        assert!(!may_grant(Role::Admin, Role::Owner));
        assert!(!may_grant(Role::Viewer, Role::Admin));
    }

    #[test]
    fn a_demoted_owner_demotes_the_token() {
        assert_eq!(effective_role(Role::Admin, Role::Viewer), Role::Viewer);
        assert_eq!(effective_role(Role::Owner, Role::Admin), Role::Admin);
        assert_eq!(effective_role(Role::Viewer, Role::Owner), Role::Viewer);
    }

    #[test]
    fn hashes_compare_in_constant_time_helper() {
        let h = hash_token("a");
        assert!(hash_eq(&h, &hash_token("a")));
        assert!(!hash_eq(&h, &hash_token("b")));
        assert!(!hash_eq(&h, &h[..31]));
    }
}
