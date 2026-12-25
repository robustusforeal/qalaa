//! Persistence for accounts, sessions, second factor, invites and servers.
//! All queries use placeholders. Bearer secrets arrive here already hashed.

use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use crate::auth::scope::AppScope;
use crate::role::Role;

fn role_of(r: &PgRow, col: &str) -> Result<Role, sqlx::Error> {
    let s: String = r.try_get(col)?;
    Role::parse(&s).ok_or_else(|| sqlx::Error::Decode("unknown role".into()))
}

#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: Uuid,
    pub username: String,
    pub password_hash: String,
    pub role: Role,
    pub totp_secret_enc: Option<Vec<u8>>,
    pub totp_enrolled: bool,
    pub totp_last_step: i64,
    /// Switched off by an Owner: no sign-in path accepts the account.
    pub disabled: bool,
}

fn user_of(r: &PgRow) -> Result<UserRow, sqlx::Error> {
    Ok(UserRow {
        id: r.try_get("id")?,
        username: r.try_get("username")?,
        password_hash: r.try_get("password_hash")?,
        role: role_of(r, "role")?,
        totp_secret_enc: r.try_get("totp_secret_enc")?,
        totp_enrolled: r.try_get("enrolled")?,
        totp_last_step: r.try_get("totp_last_step")?,
        disabled: r.try_get("disabled")?,
    })
}

macro_rules! user_select {
    ($tail:literal) => {
        concat!(
            "SELECT id, username, password_hash, role, totp_secret_enc, ",
            "totp_enrolled_at IS NOT NULL AS enrolled, totp_last_step, ",
            "disabled_at IS NOT NULL AS disabled FROM users ",
            $tail
        )
    };
}

pub async fn user_count(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(pool)
        .await
}

pub async fn find_user_by_name(
    pool: &PgPool,
    username: &str,
) -> Result<Option<UserRow>, sqlx::Error> {
    sqlx::query(user_select!("WHERE username = $1"))
        .bind(username)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(user_of)
        .transpose()
}

pub async fn find_user(pool: &PgPool, id: Uuid) -> Result<Option<UserRow>, sqlx::Error> {
    sqlx::query(user_select!("WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(user_of)
        .transpose()
}

/// The interface language code a user stored, or none when nothing is stored yet (or the
/// user is gone).
pub async fn user_language(pool: &PgPool, id: Uuid) -> Result<Option<String>, sqlx::Error> {
    let row: Option<Option<String>> =
        sqlx::query_scalar("SELECT language FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    Ok(row.flatten())
}

/// Stores a language for a user. Last write wins; `code` is a code of the language table.
pub async fn set_user_language(pool: &PgPool, id: Uuid, code: &str) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query("UPDATE users SET language = $2 WHERE id = $1")
        .bind(id)
        .bind(code)
        .execute(pool)
        .await?
        .rows_affected()
        == 1)
}

/// Stores a language only when the user has none yet: a conditional update, so two requests
/// racing at the first sign-in cannot overwrite a choice made in between.
pub async fn set_user_language_if_unset(
    pool: &PgPool,
    id: Uuid,
    code: &str,
) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("UPDATE users SET language = $2 WHERE id = $1 AND language IS NULL")
            .bind(id)
            .bind(code)
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}

#[derive(Debug, Clone)]
pub struct UserListItem {
    pub id: Uuid,
    pub username: String,
    pub role: Role,
    pub totp_enrolled: bool,
    pub scope: AppScope,
    /// Links the account to a company sign-in. Optional.
    pub email: Option<String>,
    pub disabled: bool,
}

pub async fn list_users(pool: &PgPool) -> Result<Vec<UserListItem>, sqlx::Error> {
    sqlx::query(
        "SELECT id, username, role, app_limit, email, totp_enrolled_at IS NOT NULL AS enrolled, \
                disabled_at IS NOT NULL AS disabled \
         FROM users ORDER BY username",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok(UserListItem {
            id: r.try_get("id")?,
            username: r.try_get("username")?,
            role: role_of(r, "role")?,
            totp_enrolled: r.try_get("enrolled")?,
            scope: AppScope::from_column(r.try_get("app_limit")?),
            email: r.try_get("email")?,
            disabled: r.try_get("disabled")?,
        })
    })
    .collect()
}

/// Switches a non-owner account off or on. Switching off ends the user's sessions, one-time
/// tokens and API tokens in the same transaction; the row and everything that points at it
/// stay. The Owner row is never touched. Repeating a switch is harmless. Returns false if no
/// such non-owner user exists.
pub async fn set_user_disabled(
    pool: &PgPool,
    id: Uuid,
    disabled: bool,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let query = if disabled {
        "UPDATE users SET disabled_at = COALESCE(disabled_at, now()) \
         WHERE id = $1 AND role <> 'owner'"
    } else {
        "UPDATE users SET disabled_at = NULL WHERE id = $1 AND role <> 'owner'"
    };
    let n = sqlx::query(query)
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 1 && disabled {
        for sql in [
            "DELETE FROM sessions WHERE user_id = $1",
            "DELETE FROM enrol_tokens WHERE user_id = $1",
            "DELETE FROM password_reset_tokens WHERE user_id = $1",
            "UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
        ] {
            sqlx::query(sql).bind(id).execute(&mut *tx).await?;
        }
    }
    tx.commit().await?;
    Ok(n == 1)
}

/// Revokes every live API token of `user`, inside the caller's transaction.
async fn revoke_api_tokens(tx: &mut sqlx::PgConnection, user: Uuid) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user)
    .execute(tx)
    .await?
    .rows_affected())
}

/// Replaces the user's password hash, revokes the user's API tokens and ends every session
/// except `keep` (the one that asked for the change). `old_hash` is the hash the caller
/// verified: the update applies only if it is still the stored one, so a password changed
/// meanwhile is never overwritten. Returns how many other sessions ended and how many tokens
/// were revoked, or `None` (nothing changed) if the user is gone or the stored hash is no
/// longer `old_hash`.
pub async fn change_password(
    pool: &PgPool,
    user: Uuid,
    old_hash: &str,
    password_hash: &str,
    keep: &[u8],
) -> Result<Option<(u64, u64)>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let n = sqlx::query("UPDATE users SET password_hash = $3 WHERE id = $1 AND password_hash = $2")
        .bind(user)
        .bind(old_hash)
        .bind(password_hash)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n != 1 {
        return Ok(None);
    }
    // A reset token asked for before this change must not undo it.
    sqlx::query("DELETE FROM password_reset_tokens WHERE user_id = $1")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    let ended = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id_hash <> $2")
        .bind(user)
        .bind(keep)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let revoked = revoke_api_tokens(&mut tx, user).await?;
    tx.commit().await?;
    Ok(Some((ended, revoked)))
}

/// Limits a non-owner user to `scope`, or lifts the limit, and ends that user's sessions so
/// no page opened under the old limit lives on. The owner row is never touched. Returns
/// false if no such non-owner user exists.
pub async fn set_app_scope(pool: &PgPool, id: Uuid, scope: &AppScope) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let n = sqlx::query("UPDATE users SET app_limit = $2 WHERE id = $1 AND role <> 'owner'")
        .bind(id)
        .bind(scope.ids())
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 1 {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(n == 1)
}

/// Changes a role between admin and viewer and ends that user's sessions.
/// The owner row is never touched. Returns false if no such non-owner user exists.
pub async fn set_role(pool: &PgPool, id: Uuid, role: Role) -> Result<bool, sqlx::Error> {
    if role == Role::Owner {
        return Ok(false);
    }
    let mut tx = pool.begin().await?;
    let n = sqlx::query("UPDATE users SET role = $2 WHERE id = $1 AND role <> 'owner'")
        .bind(id)
        .bind(role.as_str())
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 1 {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(n == 1)
}

// ---- first-run setup -------------------------------------------------------

/// Replaces the stored setup token hash (called at startup while no user exists).
pub async fn put_setup_token(pool: &PgPool, token_hash: &[u8]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO setup_state (id, token_hash) VALUES (1, $1)
         ON CONFLICT (id) DO UPDATE SET token_hash = EXCLUDED.token_hash, created_at = now()",
    )
    .bind(token_hash)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum SetupOutcome {
    Created(Uuid),
    /// Setup is closed: a user already exists.
    Closed,
    BadToken,
    UsernameTaken,
}

/// Creates the Owner if, and only if, no user exists and the token matches. The setup
/// token is deleted in the same transaction.
pub async fn create_owner(
    pool: &PgPool,
    token_hash: &[u8],
    username: &str,
    password_hash: &str,
) -> Result<SetupOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("LOCK TABLE users IN EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&mut *tx)
        .await?;
    if count > 0 {
        return Ok(SetupOutcome::Closed);
    }
    let matched = sqlx::query("DELETE FROM setup_state WHERE id = 1 AND token_hash = $1")
        .bind(token_hash)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if matched != 1 {
        return Ok(SetupOutcome::BadToken);
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, 'owner') RETURNING id",
    )
    .bind(username)
    .bind(password_hash)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(SetupOutcome::Created(id))
}

/// The built-in demo user. A viewer whose stored hash is not a valid password hash, so no
/// password can ever match it: the only way in is the demo sign-in button.
pub const DEMO_USERNAME: &str = "demo";

/// Creates the demo user when missing and returns its id.
pub async fn ensure_demo_user(pool: &PgPool) -> Result<Uuid, sqlx::Error> {
    sqlx::query(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, '!', 'viewer') \
         ON CONFLICT (username) DO NOTHING",
    )
    .bind(DEMO_USERNAME)
    .execute(pool)
    .await?;
    sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(DEMO_USERNAME)
        .fetch_one(pool)
        .await
}

// ---- sessions --------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    PasswordOk,
    /// Created by the setup token or an invite: the only stage allowed to enrol a factor.
    Enrol,
    Full,
}

impl Stage {
    fn as_str(self) -> &'static str {
        match self {
            Stage::PasswordOk => "password_ok",
            Stage::Enrol => "enrol",
            Stage::Full => "full",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub user_id: Uuid,
    pub username: String,
    pub role: Role,
    pub stage: Stage,
    pub csrf_token: String,
    pub totp_enrolled: bool,
    /// The apps this user is limited to; read fresh on every request.
    pub scope: AppScope,
}

/// Stores a session for `user_id`. It stores nothing, and returns false, if the user is
/// disabled: the user row is read `FOR SHARE`, so a concurrent disable either runs after this
/// insert (and deletes the session) or before it (and this insert finds nothing). A session
/// can therefore never survive a disable and come back after a later enable.
pub async fn create_session(
    pool: &PgPool,
    id_hash: &[u8],
    user_id: Uuid,
    stage: Stage,
    csrf_token: &str,
) -> Result<bool, sqlx::Error> {
    insert_session(pool, id_hash, user_id, stage, csrf_token, None).await
}

/// The pending session after a password check. It stores nothing if the password that was
/// verified is no longer the user's, so a reset also cuts off a sign-in already in flight.
pub async fn create_password_session(
    pool: &PgPool,
    id_hash: &[u8],
    user_id: Uuid,
    csrf_token: &str,
    verified_hash: &str,
) -> Result<bool, sqlx::Error> {
    let stage = Stage::PasswordOk;
    insert_session(
        pool,
        id_hash,
        user_id,
        stage,
        csrf_token,
        Some(verified_hash),
    )
    .await
}

async fn insert_session(
    pool: &PgPool,
    id_hash: &[u8],
    user_id: Uuid,
    stage: Stage,
    csrf_token: &str,
    verified_hash: Option<&str>,
) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE last_seen_at < now() - interval '7 days'")
        .execute(pool)
        .await?;
    let n = sqlx::query(
        "INSERT INTO sessions (id_hash, user_id, stage, csrf_token)
         SELECT $1::bytea, id, $3::text, $4::text FROM users
         WHERE id = $2 AND disabled_at IS NULL
           AND ($5::text IS NULL OR password_hash = $5) FOR SHARE",
    )
    .bind(id_hash)
    .bind(user_id)
    .bind(stage.as_str())
    .bind(csrf_token)
    .bind(verified_hash)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Starts a full session for someone who just proved their second factor, in place of the
/// pending session `previous`. Unlike `create_session` it stores nothing unless the user STILL
/// has a factor and that pending session still exists, and it locks the user row while it
/// checks. A factor or password reset therefore either runs after this and deletes the new
/// session, or before and makes this fail: a sign-in already in flight cannot outlive it.
/// False means refused.
pub async fn create_factor_session(
    pool: &PgPool,
    id_hash: &[u8],
    user_id: Uuid,
    csrf_token: &str,
    previous: &[u8],
) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE last_seen_at < now() - interval '7 days'")
        .execute(pool)
        .await?;
    let mut tx = pool.begin().await?;
    let user: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM users
         WHERE id = $1 AND totp_enrolled_at IS NOT NULL AND disabled_at IS NULL FOR SHARE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let spent = sqlx::query("DELETE FROM sessions WHERE id_hash = $1 AND user_id = $2")
        .bind(previous)
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if user.is_none() || spent != 1 {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO sessions (id_hash, user_id, stage, csrf_token) VALUES ($1, $2, 'full', $3)",
    )
    .bind(id_hash)
    .bind(user_id)
    .bind(csrf_token)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Returns the session if it is within both the idle and the absolute timeout, and
/// slides the idle timer forward. Expired rows are removed.
pub async fn touch_session(
    pool: &PgPool,
    id_hash: &[u8],
    idle_secs: f64,
    absolute_secs: f64,
) -> Result<Option<SessionInfo>, sqlx::Error> {
    let row = sqlx::query(
        "UPDATE sessions s SET last_seen_at = now() FROM users u
         WHERE s.user_id = u.id AND s.id_hash = $1 AND u.disabled_at IS NULL
           AND s.last_seen_at > now() - make_interval(secs => $2)
           AND s.created_at   > now() - make_interval(secs => $3)
         RETURNING s.user_id, u.username, u.role, s.stage, s.csrf_token, u.app_limit,
                   u.totp_enrolled_at IS NOT NULL AS enrolled",
    )
    .bind(id_hash)
    .bind(idle_secs)
    .bind(absolute_secs)
    .fetch_optional(pool)
    .await?;
    let Some(r) = row else {
        sqlx::query(
            "DELETE FROM sessions WHERE id_hash = $1 AND
             (last_seen_at <= now() - make_interval(secs => $2)
              OR created_at <= now() - make_interval(secs => $3))",
        )
        .bind(id_hash)
        .bind(idle_secs)
        .bind(absolute_secs)
        .execute(pool)
        .await?;
        return Ok(None);
    };
    let stage: String = r.try_get("stage")?;
    let enrolled: bool = r.try_get("enrolled")?;
    Ok(Some(SessionInfo {
        user_id: r.try_get("user_id")?,
        username: r.try_get("username")?,
        role: role_of(&r, "role")?,
        stage: match stage.as_str() {
            "full" => Stage::Full,
            // Enrolled in another tab meanwhile: this session now owes a code, not a setup.
            "enrol" if !enrolled => Stage::Enrol,
            _ => Stage::PasswordOk,
        },
        csrf_token: r.try_get("csrf_token")?,
        totp_enrolled: enrolled,
        scope: AppScope::from_column(r.try_get("app_limit")?),
    }))
}

pub async fn revoke_session(pool: &PgPool, id_hash: &[u8]) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE id_hash = $1")
        .bind(id_hash)
        .execute(pool)
        .await?;
    Ok(())
}

/// One of a user's own sessions, as shown on the sessions page. `handle` is a one-way
/// public label derived from the stored hash: it names the row but is never a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionItem {
    pub handle: String,
    pub created_at: String,
    pub last_seen_at: String,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    pub current: bool,
}

/// Records where a full session was signed in from.
pub async fn set_session_client(
    pool: &PgPool,
    id_hash: &[u8],
    ip: &str,
    agent: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE sessions SET client_ip = $2, user_agent = NULLIF($3, '') WHERE id_hash = $1",
    )
    .bind(id_hash)
    .bind(ip)
    .bind(agent)
    .execute(pool)
    .await?;
    Ok(())
}

/// SQL for the public handle: 16 hex chars of SHA-256 over a fixed label plus the stored hash.
macro_rules! handle_sql {
    () => {
        "encode(substr(sha256(convert_to('qalaa.session-handle', 'UTF8') || id_hash), 1, 8), 'hex')"
    };
}

/// True for the shape `list_user_sessions` hands out; anything else cannot name a session.
pub fn is_session_handle(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The user's own live full sessions, newest activity first.
pub async fn list_user_sessions(
    pool: &PgPool,
    user_id: Uuid,
    current: &[u8],
    idle_secs: f64,
    absolute_secs: f64,
) -> Result<Vec<SessionItem>, sqlx::Error> {
    let rows = sqlx::query(concat!(
        "SELECT ",
        handle_sql!(),
        " AS handle, id_hash = $2 AS current, client_ip, user_agent,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created,
                to_char(last_seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS seen
         FROM sessions
         WHERE user_id = $1 AND stage = 'full'
           AND last_seen_at > now() - make_interval(secs => $3)
           AND created_at   > now() - make_interval(secs => $4)
         ORDER BY last_seen_at DESC"
    ))
    .bind(user_id)
    .bind(current)
    .bind(idle_secs)
    .bind(absolute_secs)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(SessionItem {
                handle: r.try_get("handle")?,
                created_at: r.try_get("created")?,
                last_seen_at: r.try_get("seen")?,
                client_ip: r.try_get("client_ip")?,
                user_agent: r.try_get("user_agent")?,
                current: r.try_get("current")?,
            })
        })
        .collect()
}

/// Ends one of the user's own sessions other than the current one. A handle that is
/// unknown, belongs to someone else or is the current session all give `false`.
pub async fn revoke_user_session(
    pool: &PgPool,
    user_id: Uuid,
    handle: &str,
    current: &[u8],
) -> Result<bool, sqlx::Error> {
    if !is_session_handle(handle) {
        return Ok(false);
    }
    let done = sqlx::query(concat!(
        "DELETE FROM sessions WHERE user_id = $1 AND id_hash <> $2 AND ",
        handle_sql!(),
        " = $3"
    ))
    .bind(user_id)
    .bind(current)
    .bind(handle)
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// Ends every session of the user except the current one. Returns how many ended.
pub async fn revoke_other_sessions(
    pool: &PgPool,
    user_id: Uuid,
    current: &[u8],
) -> Result<u64, sqlx::Error> {
    Ok(
        sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id_hash <> $2")
            .bind(user_id)
            .bind(current)
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

/// Records that this session just proved its user again (password or second factor).
pub async fn mark_reauth(pool: &PgPool, id_hash: &[u8]) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("UPDATE sessions SET reauth_at = now() WHERE id_hash = $1")
            .bind(id_hash)
            .execute(pool)
            .await?
            .rows_affected()
            == 1,
    )
}

/// Seconds since this session last proved its user again, or `None` if it never did.
pub async fn reauth_age_secs(pool: &PgPool, id_hash: &[u8]) -> Result<Option<f64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT extract(epoch FROM (now() - reauth_at))::float8 FROM sessions WHERE id_hash = $1",
    )
    .bind(id_hash)
    .fetch_optional(pool)
    .await
    .map(Option::flatten)
}

// ---- second factor ---------------------------------------------------------

/// Stores a pending (not yet confirmed) encrypted secret. No effect once enrolled.
pub async fn put_pending_totp(
    pool: &PgPool,
    user: Uuid,
    sealed: &[u8],
) -> Result<bool, sqlx::Error> {
    let n = sqlx::query(
        "UPDATE users SET totp_secret_enc = $2 WHERE id = $1 AND totp_enrolled_at IS NULL",
    )
    .bind(user)
    .bind(sealed)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Confirms enrolment and stores the hashed recovery codes atomically.
pub async fn confirm_totp(
    pool: &PgPool,
    user: Uuid,
    step: i64,
    recovery_hashes: &[[u8; 32]],
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let n = sqlx::query(
        "UPDATE users SET totp_enrolled_at = now(), totp_last_step = $2
         WHERE id = $1 AND totp_enrolled_at IS NULL AND totp_secret_enc IS NOT NULL",
    )
    .bind(user)
    .bind(step)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n != 1 {
        return Ok(false);
    }
    for h in recovery_hashes {
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)")
            .bind(user)
            .bind(h.as_slice())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(true)
}

pub async fn recovery_codes_left(pool: &PgPool, user: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL")
        .bind(user)
        .fetch_one(pool)
        .await
}

/// An authenticator that replaces the confirmed one: the sealed secret and the step of the
/// code that proved it.
pub struct NewFactor<'a> {
    pub sealed: &'a [u8],
    pub step: i64,
}

/// Replaces an enrolled user's recovery codes, and the authenticator when `factor` is given,
/// and ends the user's other sessions, all or nothing. `None` if the user is not enrolled.
pub async fn renew_second_factor(
    pool: &PgPool,
    user: Uuid,
    factor: Option<NewFactor<'_>>,
    recovery_hashes: &[[u8; 32]],
    keep: &[u8],
) -> Result<Option<u64>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Locks the user row, so two renewals cannot mix their codes.
    let found: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM users WHERE id = $1 AND totp_enrolled_at IS NOT NULL FOR UPDATE",
    )
    .bind(user)
    .fetch_optional(&mut *tx)
    .await?;
    if found.is_none() {
        return Ok(None);
    }
    if let Some(f) = factor {
        sqlx::query("UPDATE users SET totp_secret_enc = $2, totp_last_step = $3 WHERE id = $1")
            .bind(user)
            .bind(f.sealed)
            .bind(f.step)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    for h in recovery_hashes {
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)")
            .bind(user)
            .bind(h.as_slice())
            .execute(&mut *tx)
            .await?;
    }
    let ended = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id_hash <> $2")
        .bind(user)
        .bind(keep)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(Some(ended))
}

/// Atomic replay guard: true only if `step` is newer than the last accepted one.
pub async fn advance_totp_step(pool: &PgPool, user: Uuid, step: i64) -> Result<bool, sqlx::Error> {
    let n =
        sqlx::query("UPDATE users SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2")
            .bind(user)
            .bind(step)
            .execute(pool)
            .await?
            .rows_affected();
    Ok(n == 1)
}

/// Consumes a recovery code. True only the first time.
pub async fn use_recovery_code(
    pool: &PgPool,
    user: Uuid,
    code_hash: &[u8],
) -> Result<bool, sqlx::Error> {
    let n = sqlx::query(
        "UPDATE recovery_codes SET used_at = now()
         WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL",
    )
    .bind(user)
    .bind(code_hash)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(n == 1)
}

/// Host-side recovery: clears the user's second factor, recovery codes, sessions, API tokens
/// and any earlier recovery token, and stores the hash of a new one-time enrol token. Returns the
/// user's id and role, or `None` if no such user exists. All or nothing: the system audit row
/// named `audit_action` is written in the same transaction, so no reset goes unrecorded.
pub async fn reset_second_factor(
    pool: &PgPool,
    username: &str,
    token_hash: &[u8],
    ttl_secs: f64,
    audit_action: &str,
) -> Result<Option<(Uuid, Role)>, sqlx::Error> {
    let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE username = $1")
        .bind(username)
        .fetch_optional(pool)
        .await?;
    match id {
        Some(id) => reset_factor(pool, id, ResetBy::Host, token_hash, ttl_secs, audit_action).await,
        None => Ok(None),
    }
}

/// Who asked for a second-factor reset, as the audit row records it.
#[derive(Debug, Clone, Copy)]
enum ResetBy {
    /// `qalaa-web reset-2fa` on the panel host. May reset any account.
    Host,
    /// An Owner in the panel. Never reaches an Owner account, not even their own.
    Owner(Uuid),
}

/// The panel's version of `reset_second_factor`: an Owner clears a non-owner user's second
/// factor by id. `None` if no such non-owner user exists (an Owner account is refused).
pub async fn reset_second_factor_by_owner(
    pool: &PgPool,
    owner: Uuid,
    target: Uuid,
    token_hash: &[u8],
    ttl_secs: f64,
    audit_action: &str,
) -> Result<Option<(Uuid, Role)>, sqlx::Error> {
    reset_factor(
        pool,
        target,
        ResetBy::Owner(owner),
        token_hash,
        ttl_secs,
        audit_action,
    )
    .await
}

async fn reset_factor(
    pool: &PgPool,
    target: Uuid,
    by: ResetBy,
    token_hash: &[u8],
    ttl_secs: f64,
    audit_action: &str,
) -> Result<Option<(Uuid, Role)>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query(
        "UPDATE users SET totp_secret_enc = NULL, totp_enrolled_at = NULL, totp_last_step = 0
         WHERE id = $1 AND ($2 OR role <> 'owner') RETURNING id, role",
    )
    .bind(target)
    .bind(matches!(by, ResetBy::Host))
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let id: Uuid = row.try_get("id")?;
    let role = role_of(&row, "role")?;
    for sql in [
        "DELETE FROM recovery_codes WHERE user_id = $1",
        "DELETE FROM sessions WHERE user_id = $1",
        "DELETE FROM enrol_tokens WHERE user_id = $1",
    ] {
        sqlx::query(sql).bind(id).execute(&mut *tx).await?;
    }
    let revoked = revoke_api_tokens(&mut tx, id).await?;
    sqlx::query(
        "INSERT INTO enrol_tokens (token_hash, user_id, expires_at)
         VALUES ($1, $2, now() + make_interval(secs => $3))",
    )
    .bind(token_hash)
    .bind(id)
    .bind(ttl_secs)
    .execute(&mut *tx)
    .await?;
    let (actor_kind, actor_id, actor_role) = match by {
        ResetBy::Host => ("system", "host-cli".to_owned(), None),
        ResetBy::Owner(o) => ("user", o.to_string(), Some(Role::Owner)),
    };
    let ev = crate::audit::AuditEvent {
        actor_kind,
        actor_id,
        actor_role,
        action: audit_action.to_owned(),
        resource: "users".to_owned(),
        outcome: crate::audit::Outcome::Success,
        detail: serde_json::json!({
            "user": id.to_string(),
            "role": role.as_str(),
            "api_tokens_revoked": revoked,
        }),
    };
    crate::audit::append(&mut *tx, &ev).await?;
    tx.commit().await?;
    Ok(Some((id, role)))
}

/// Stores the hash of a one-time password reset token for `target`, replacing an earlier one.
/// `owner` is the Owner asking from the panel, who never reaches an Owner account; `None` is
/// the host command, which reaches any account. `None` back (nothing written) if there is no
/// such account, it is disabled or it signs in through a provider only. Nothing about the
/// account changes until the token is used.
pub async fn issue_password_reset(
    pool: &PgPool,
    target: Uuid,
    owner: Option<Uuid>,
    token_hash: &[u8],
    ttl_secs: f64,
    audit_action: &str,
) -> Result<Option<Role>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query(
        "SELECT role FROM users WHERE id = $1 AND password_hash <> '!' AND disabled_at IS NULL
           AND ($2 OR role <> 'owner') FOR UPDATE",
    )
    .bind(target)
    .bind(owner.is_none())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let role = role_of(&row, "role")?;
    sqlx::query(
        "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at)
         VALUES ($1, $2, now() + make_interval(secs => $3))
         ON CONFLICT (user_id) DO UPDATE
         SET token_hash = EXCLUDED.token_hash, expires_at = EXCLUDED.expires_at",
    )
    .bind(token_hash)
    .bind(target)
    .bind(ttl_secs)
    .execute(&mut *tx)
    .await?;
    let (actor_kind, actor_id, actor_role) = match owner {
        None => ("system", "host-cli".to_owned(), None),
        Some(o) => ("user", o.to_string(), Some(Role::Owner)),
    };
    let ev = crate::audit::AuditEvent {
        actor_kind,
        actor_id,
        actor_role,
        action: audit_action.to_owned(),
        resource: "users".to_owned(),
        outcome: crate::audit::Outcome::Success,
        detail: serde_json::json!({ "user": target.to_string(), "role": role.as_str() }),
    };
    crate::audit::append(&mut *tx, &ev).await?;
    tx.commit().await?;
    Ok(Some(role))
}

/// Single use, in one transaction: spends the reset token, sets the new password hash, ends
/// every session, revokes the API tokens and writes the audit row. The second factor is not
/// touched. `None` (nothing changed) if the token is unknown, used or expired, or the account
/// is disabled or has no password.
pub async fn redeem_password_reset(
    pool: &PgPool,
    token_hash: &[u8],
    password_hash: &str,
    ip: &str,
    audit_action: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // The user row first, as `issue_password_reset` and a disable lock it.
    let user: Option<Uuid> = sqlx::query_scalar(
        "SELECT u.id FROM password_reset_tokens t JOIN users u ON u.id = t.user_id
         WHERE t.token_hash = $1 AND t.expires_at > now()
           AND u.password_hash <> '!' AND u.disabled_at IS NULL
         FOR UPDATE OF u",
    )
    .bind(token_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(user) = user else {
        return Ok(None);
    };
    let spent = sqlx::query("DELETE FROM password_reset_tokens WHERE token_hash = $1")
        .bind(token_hash)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if spent != 1 {
        return Ok(None);
    }
    sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
        .bind(user)
        .bind(password_hash)
        .execute(&mut *tx)
        .await?;
    for sql in [
        "DELETE FROM sessions WHERE user_id = $1",
        "UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    ] {
        sqlx::query(sql).bind(user).execute(&mut *tx).await?;
    }
    let ev = crate::audit::AuditEvent {
        actor_kind: "user",
        actor_id: "anonymous".to_owned(),
        actor_role: None,
        action: audit_action.to_owned(),
        resource: "users".to_owned(),
        outcome: crate::audit::Outcome::Success,
        detail: serde_json::json!({ "user": user.to_string(), "ip": ip }),
    };
    crate::audit::append(&mut *tx, &ev).await?;
    tx.commit().await?;
    Ok(Some(user))
}

/// The account and password hash a still usable recovery token belongs to. Spends nothing.
pub async fn enrol_token_account(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT u.id, u.password_hash FROM enrol_tokens t JOIN users u ON u.id = t.user_id
         WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.expires_at > now()
           AND u.totp_enrolled_at IS NULL AND u.disabled_at IS NULL",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await
}

/// Single use, in one transaction: spends the recovery token and starts the enrol session
/// `id_hash` for its user. If the session cannot be stored the token stays unspent. The user
/// whose token this is, or `None` if it is unknown, used, expired or the account has a factor.
pub async fn redeem_enrol_token(
    pool: &PgPool,
    token_hash: &[u8],
    id_hash: &[u8],
    csrf_token: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // Lock the user row first (shared, only if enabled and not enrolled): a concurrent disable
    // or host reset then either finishes before this check or waits until this commits.
    let owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT u.id FROM enrol_tokens t JOIN users u ON u.id = t.user_id
         WHERE t.token_hash = $1 AND t.used_at IS NULL AND t.expires_at > now()
           AND u.totp_enrolled_at IS NULL AND u.disabled_at IS NULL
         FOR SHARE OF u",
    )
    .bind(token_hash)
    .fetch_optional(&mut *tx)
    .await?;
    if owner.is_none() {
        return Ok(None);
    }
    let user: Option<Uuid> = sqlx::query_scalar(
        "UPDATE enrol_tokens SET used_at = now()
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()
         RETURNING user_id",
    )
    .bind(token_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(user) = user else {
        return Ok(None);
    };
    sqlx::query(
        "INSERT INTO sessions (id_hash, user_id, stage, csrf_token) VALUES ($1, $2, 'enrol', $3)",
    )
    .bind(id_hash)
    .bind(user)
    .bind(csrf_token)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(user))
}

// ---- invites ---------------------------------------------------------------

pub async fn create_invite(
    pool: &PgPool,
    created_by: Uuid,
    role: Role,
    token_hash: &[u8],
    ttl_secs: f64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO invites (token_hash, role, created_by, expires_at)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4))",
    )
    .bind(token_hash)
    .bind(role.as_str())
    .bind(created_by)
    .bind(ttl_secs)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn invite_is_valid(pool: &PgPool, token_hash: &[u8]) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM invites WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now())",
    )
    .bind(token_hash)
    .fetch_one(pool)
    .await
}

/// An invite that can still be used. The token is only stored as a hash and never leaves here.
pub struct PendingInvite {
    pub id: Uuid,
    pub role: Role,
    pub created_by: String,
    pub expires_at: i64,
}

pub async fn list_pending_invites(pool: &PgPool) -> Result<Vec<PendingInvite>, sqlx::Error> {
    sqlx::query(
        "SELECT i.id, i.role, u.username, extract(epoch FROM i.expires_at)::bigint AS expires \
         FROM invites i JOIN users u ON u.id = i.created_by \
         WHERE i.used_at IS NULL AND i.expires_at > now() ORDER BY i.created_at",
    )
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| {
        Ok(PendingInvite {
            id: r.try_get("id")?,
            role: role_of(r, "role")?,
            created_by: r.try_get("username")?,
            expires_at: r.try_get("expires")?,
        })
    })
    .collect()
}

/// Deletes an unused invite, so its link answers like one that never existed. Returns the
/// role it would have granted, or `None` if there is no such unused invite.
pub async fn revoke_invite(pool: &PgPool, id: Uuid) -> Result<Option<Role>, sqlx::Error> {
    sqlx::query("DELETE FROM invites WHERE id = $1 AND used_at IS NULL RETURNING role")
        .bind(id)
        .fetch_optional(pool)
        .await?
        .map(|r| role_of(&r, "role"))
        .transpose()
}

#[derive(Debug, PartialEq, Eq)]
pub enum InviteOutcome {
    Created(Uuid, Role),
    /// Unknown, expired or already used. One answer on purpose.
    Invalid,
    UsernameTaken,
}

/// Single-use: the invite is marked used in the same transaction that creates the user.
pub async fn accept_invite(
    pool: &PgPool,
    token_hash: &[u8],
    username: &str,
    password_hash: &str,
) -> Result<InviteOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let row = sqlx::query(
        "UPDATE invites SET used_at = now()
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING role",
    )
    .bind(token_hash)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        return Ok(InviteOutcome::Invalid);
    };
    let role = role_of(&row, "role")?;
    // A fresh invite resets an account that never finished enrolling (the Owner's way to
    // recover a half-created user). Enrolled accounts and the owner are never touched, nor
    // are accounts without a password ('!') or with a linked email: those can sign in
    // through a provider and have no second factor of their own, so they only look unfinished.
    // Nor is an account the host reset (it has a recovery token row): it keeps its password
    // and role, and only the holder of that token may start enrolling again.
    let reset: Option<Uuid> = sqlx::query_scalar(
        "UPDATE users SET password_hash = $2, role = $3, totp_secret_enc = NULL, totp_last_step = 0
         WHERE username = $1 AND totp_enrolled_at IS NULL AND role <> 'owner'
           AND password_hash <> '!' AND email IS NULL AND disabled_at IS NULL
           AND NOT EXISTS (SELECT 1 FROM enrol_tokens WHERE user_id = users.id)
         RETURNING id",
    )
    .bind(username)
    .bind(password_hash)
    .bind(role.as_str())
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(id) = reset {
        sqlx::query("DELETE FROM password_reset_tokens WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(InviteOutcome::Created(id, role));
    }
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE username = $1)")
        .bind(username)
        .fetch_one(&mut *tx)
        .await?;
    if taken {
        return Ok(InviteOutcome::UsernameTaken); // tx dropped: invite stays unused
    }
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(username)
    .bind(password_hash)
    .bind(role.as_str())
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(InviteOutcome::Created(id, role))
}

// ---- servers ---------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ServerRecord {
    pub id: Uuid,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub ssh_user: String,
    pub ssh_key_path: String,
    pub host_key_fingerprint: String,
}

fn server_of(r: &PgRow) -> Result<ServerRecord, sqlx::Error> {
    let port: i32 = r.try_get("port")?;
    Ok(ServerRecord {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        host: r.try_get("host")?,
        port: u16::try_from(port).map_err(|e| sqlx::Error::Decode(Box::new(e)))?,
        ssh_user: r.try_get("ssh_user")?,
        ssh_key_path: r.try_get("ssh_key_path")?,
        host_key_fingerprint: r.try_get("host_key_fingerprint")?,
    })
}

macro_rules! server_select {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, host, port, ssh_user, ssh_key_path, host_key_fingerprint ",
            "FROM servers ",
            $tail
        )
    };
}

pub async fn list_server_records(pool: &PgPool) -> Result<Vec<ServerRecord>, sqlx::Error> {
    sqlx::query(server_select!("ORDER BY name"))
        .fetch_all(pool)
        .await?
        .iter()
        .map(server_of)
        .collect()
}

pub async fn get_server(pool: &PgPool, id: Uuid) -> Result<Option<ServerRecord>, sqlx::Error> {
    sqlx::query(server_select!("WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(server_of)
        .transpose()
}

/// False if the name is already used.
pub async fn add_server(pool: &PgPool, s: &ServerRecord) -> Result<bool, sqlx::Error> {
    let n = sqlx::query(
        "INSERT INTO servers (name, host, port, ssh_user, ssh_key_path, host_key_fingerprint)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (name) DO NOTHING",
    )
    .bind(&s.name)
    .bind(&s.host)
    .bind(i32::from(s.port))
    .bind(&s.ssh_user)
    .bind(&s.ssh_key_path)
    .bind(&s.host_key_fingerprint)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(n == 1)
}

#[derive(Debug, PartialEq, Eq)]
pub enum TargetUpdate {
    Done,
    /// The stored target is no longer the one the caller loaded.
    Changed,
    /// An app on the server has a deploy, rollback or recovery running, or a restart lease.
    Busy,
    NotFound,
}

/// Changes where a server is reached and the key pinned for it, from the target `old` the
/// caller loaded. The row keeps its id, so apps and history stay attached. Nothing changes
/// if the stored target is no longer `old`, or while any app on the server is being deployed,
/// rolled back, recovered or restarted: the app rows are locked, so none can start meanwhile.
pub async fn update_server_target(
    pool: &PgPool,
    old: &ServerRecord,
    host: &str,
    port: u16,
    ssh_user: &str,
    host_key_fingerprint: &str,
) -> Result<TargetUpdate, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT id FROM apps WHERE server_id = $1 FOR UPDATE")
        .bind(old.id)
        .fetch_all(&mut *tx)
        .await?;
    let busy: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM apps a WHERE a.server_id = $1 AND (
                a.restart_until > now()
                OR EXISTS (SELECT 1 FROM deployments d
                            WHERE d.app_id = a.id AND d.status IN ('pending', 'running'))
                OR EXISTS (SELECT 1 FROM recovery_steps s JOIN recoveries r ON r.id = s.recovery_id
                            WHERE r.status = 'running' AND s.app_id = a.id
                              AND s.status IN ('pending', 'running'))))",
    )
    .bind(old.id)
    .fetch_one(&mut *tx)
    .await?;
    if busy {
        return Ok(TargetUpdate::Busy);
    }
    let n = sqlx::query(
        "UPDATE servers SET host = $6, port = $7, ssh_user = $8, host_key_fingerprint = $9
         WHERE id = $1 AND host = $2 AND port = $3 AND ssh_user = $4
           AND host_key_fingerprint = $5",
    )
    .bind(old.id)
    .bind(&old.host)
    .bind(i32::from(old.port))
    .bind(&old.ssh_user)
    .bind(&old.host_key_fingerprint)
    .bind(host)
    .bind(i32::from(port))
    .bind(ssh_user)
    .bind(host_key_fingerprint)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n == 1 {
        tx.commit().await?;
        return Ok(TargetUpdate::Done);
    }
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM servers WHERE id = $1)")
        .bind(old.id)
        .fetch_one(&mut *tx)
        .await?;
    Ok(if exists {
        TargetUpdate::Changed
    } else {
        TargetUpdate::NotFound
    })
}

pub async fn remove_server(db: impl sqlx::PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    let n = sqlx::query("DELETE FROM servers WHERE id = $1")
        .bind(id)
        .execute(db)
        .await?
        .rows_affected();
    Ok(n == 1)
}

#[cfg(test)]
mod session_handle_tests {
    use super::is_session_handle;

    #[test]
    fn only_sixteen_lowercase_hex_chars_name_a_session() {
        assert!(is_session_handle("0123456789abcdef"));
        assert!(!is_session_handle("0123456789ABCDEF"));
        assert!(!is_session_handle("0123456789abcde"));
        assert!(!is_session_handle("0123456789abcdeg"));
        assert!(!is_session_handle(""));
    }
}
