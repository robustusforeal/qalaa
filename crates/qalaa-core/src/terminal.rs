//! The container terminal: who may open it, how a session is recorded, and where the
//! recordings are kept. The recording is asciinema v2 (a header line, then one JSON array
//! per event) and is sealed with the panel key before it reaches the database.

use sqlx::{PgPool, Row, postgres::PgRow};
use uuid::Uuid;

use crate::auth::AuthError;
use crate::auth::crypto::SecretBox;
use crate::role::Role;

/// A terminal needs the Owner to have proved who they are this recently.
pub const REAUTH_WINDOW_SECS: f64 = 300.0;
/// A session with no key pressed for this long is closed.
pub const IDLE_SECS: u64 = 15 * 60;
/// A session is closed after this long, however busy it is.
pub const MAX_SECS: u64 = 3600;
/// A recording stops growing here. The session goes on, and the recording says so.
pub const MAX_RECORDING_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    NotOwner,
    NeedReauth,
}

/// The one rule for the terminal pages, the recordings and the WebSocket upgrade.
/// `reauth_age_secs` is how long ago this session proved the user again, if it ever did.
pub fn guard(role: Role, reauth_age_secs: Option<f64>) -> Result<(), Deny> {
    if !role.may_open_container_terminal() {
        return Err(Deny::NotOwner);
    }
    match reauth_age_secs {
        Some(age) if (0.0..=REAUTH_WINDOW_SECS).contains(&age) => Ok(()),
        _ => Err(Deny::NeedReauth),
    }
}

// ---- recording -------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Out,
    In,
}

impl Stream {
    fn code(self) -> &'static str {
        match self {
            Stream::Out => "o",
            Stream::In => "i",
        }
    }
}

/// Splits the valid UTF-8 prefix off `pending + chunk` and keeps an incomplete character
/// at the end for the next chunk. Bytes that can never be UTF-8 become U+FFFD.
fn take_text(pending: &mut Vec<u8>, chunk: &[u8]) -> String {
    pending.extend_from_slice(chunk);
    match std::str::from_utf8(pending) {
        Ok(s) => {
            let s = s.to_owned();
            pending.clear();
            s
        }
        Err(e) if e.error_len().is_none() => {
            let n = e.valid_up_to();
            let s = String::from_utf8_lossy(&pending[..n]).into_owned();
            pending.drain(..n);
            s
        }
        Err(_) => {
            let s = String::from_utf8_lossy(pending).into_owned();
            pending.clear();
            s
        }
    }
}

pub struct Recorder {
    cast: Vec<u8>,
    pending_out: Vec<u8>,
    pending_in: Vec<u8>,
    truncated: bool,
}

impl Recorder {
    pub fn new(cols: u32, rows: u32, started_at: i64, title: &str) -> Self {
        let header = serde_json::json!({
            "version": 2,
            "width": cols,
            "height": rows,
            "timestamp": started_at,
            "env": { "TERM": "xterm-256color" },
            "title": title,
        });
        let mut cast = header.to_string().into_bytes();
        cast.push(b'\n');
        Self {
            cast,
            pending_out: Vec::new(),
            pending_in: Vec::new(),
            truncated: false,
        }
    }

    /// Adds one event. `elapsed` is seconds since the session started.
    pub fn event(&mut self, elapsed: f64, stream: Stream, data: &[u8]) {
        let pending = match stream {
            Stream::Out => &mut self.pending_out,
            Stream::In => &mut self.pending_in,
        };
        let text = take_text(pending, data);
        if text.is_empty() {
            return;
        }
        let t = (elapsed * 1e6).round() / 1e6;
        let line = serde_json::json!([t, stream.code(), text]).to_string();
        if self.cast.len() + line.len() + 1 > MAX_RECORDING_BYTES {
            self.truncated = true;
            return;
        }
        self.cast.extend_from_slice(line.as_bytes());
        self.cast.push(b'\n');
    }

    pub fn cast(&self) -> &[u8] {
        &self.cast
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn seal(&self, vault: &SecretBox, session: Uuid) -> Result<Vec<u8>, AuthError> {
        vault.seal(&self.cast, &aad(session))
    }
}

pub(crate) fn aad(session: Uuid) -> Vec<u8> {
    format!("terminal:{session}").into_bytes()
}

/// The recording of a session, opened. It only opens with the id it was sealed for.
pub fn open_recording(
    vault: &SecretBox,
    session: Uuid,
    sealed: &[u8],
) -> Result<Vec<u8>, AuthError> {
    vault.open(sealed, &aad(session))
}

// ---- sessions --------------------------------------------------------------

pub struct NewSession<'a> {
    pub id: Uuid,
    pub user_id: Uuid,
    pub username: &'a str,
    pub server_id: Uuid,
    pub server_name: &'a str,
    pub container: &'a str,
    pub ip: &'a str,
}

pub async fn begin(pool: &PgPool, s: &NewSession<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO terminal_sessions (id, user_id, username, server_id, server_name, container, ip)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(s.id)
    .bind(s.user_id)
    .bind(s.username)
    .bind(s.server_id)
    .bind(s.server_name)
    .bind(s.container)
    .bind(s.ip)
    .execute(pool)
    .await?;
    Ok(())
}

pub struct Progress<'a> {
    pub sealed: &'a [u8],
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub truncated: bool,
}

/// Stores the recording so far. Called every few seconds, so a crash loses seconds.
pub async fn checkpoint(pool: &PgPool, id: Uuid, p: &Progress<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE terminal_sessions SET recording_enc = $2, bytes_in = $3, bytes_out = $4,
                recording_truncated = $5 WHERE id = $1 AND ended_at IS NULL",
    )
    .bind(id)
    .bind(p.sealed)
    .bind(p.bytes_in)
    .bind(p.bytes_out)
    .bind(p.truncated)
    .execute(pool)
    .await?;
    Ok(())
}

/// Closes the session with its last recording. Returns how long it lasted in seconds.
pub async fn finish(
    pool: &PgPool,
    id: Uuid,
    reason: &str,
    last: Option<&Progress<'_>>,
) -> Result<Option<i64>, sqlx::Error> {
    let row = sqlx::query(
        "UPDATE terminal_sessions SET ended_at = now(), end_reason = $2,
                recording_enc = coalesce($3, recording_enc),
                bytes_in = coalesce($4, bytes_in), bytes_out = coalesce($5, bytes_out),
                recording_truncated = coalesce($6, recording_truncated)
         WHERE id = $1 AND ended_at IS NULL
         RETURNING extract(epoch FROM (ended_at - started_at))::bigint AS secs",
    )
    .bind(id)
    .bind(reason)
    .bind(last.map(|p| p.sealed))
    .bind(last.map(|p| p.bytes_in))
    .bind(last.map(|p| p.bytes_out))
    .bind(last.map(|p| p.truncated))
    .fetch_optional(pool)
    .await?;
    row.map(|r| r.try_get("secs")).transpose()
}

/// Sessions a stopped panel left open are closed. Their recording is whatever the last
/// checkpoint saved.
pub async fn fail_interrupted(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE terminal_sessions SET ended_at = now(), end_reason = 'interrupted' WHERE ended_at IS NULL",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: Uuid,
    pub username: String,
    pub server_name: String,
    pub container: String,
    pub ip: String,
    /// Unix seconds.
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub end_reason: Option<String>,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub has_recording: bool,
    /// The recording was deleted by an Owner or by the retention cleanup.
    pub recording_deleted: bool,
    pub truncated: bool,
}

fn session_of(r: &PgRow) -> Result<SessionRow, sqlx::Error> {
    Ok(SessionRow {
        id: r.try_get("id")?,
        username: r.try_get("username")?,
        server_name: r.try_get("server_name")?,
        container: r.try_get("container")?,
        ip: r.try_get("ip")?,
        started_at: r.try_get("started")?,
        ended_at: r.try_get("ended")?,
        end_reason: r.try_get("end_reason")?,
        bytes_in: r.try_get("bytes_in")?,
        bytes_out: r.try_get("bytes_out")?,
        has_recording: r.try_get("has_recording")?,
        recording_deleted: r.try_get("recording_deleted")?,
        truncated: r.try_get("recording_truncated")?,
    })
}

macro_rules! session_select {
    ($tail:literal) => {
        concat!(
            "SELECT id, username, server_name, container, ip, ",
            "extract(epoch FROM started_at)::bigint AS started, ",
            "extract(epoch FROM ended_at)::bigint AS ended, ",
            "end_reason, bytes_in, bytes_out, recording_enc IS NOT NULL AS has_recording, ",
            "recording_deleted_at IS NOT NULL AS recording_deleted, ",
            "recording_truncated FROM terminal_sessions ",
            $tail
        )
    };
}

pub async fn list(
    pool: &PgPool,
    limit: i64,
    before: Option<Uuid>,
) -> Result<Vec<SessionRow>, sqlx::Error> {
    sqlx::query(session_select!(
        "WHERE $2::uuid IS NULL OR (started_at, id) < \
         (SELECT started_at, id FROM terminal_sessions WHERE id = $2) \
         ORDER BY started_at DESC, id DESC LIMIT $1"
    ))
    .bind(limit)
    .bind(before)
    .fetch_all(pool)
    .await?
    .iter()
    .map(session_of)
    .collect()
}

pub async fn get(pool: &PgPool, id: Uuid) -> Result<Option<SessionRow>, sqlx::Error> {
    sqlx::query(session_select!("WHERE id = $1"))
        .bind(id)
        .fetch_optional(pool)
        .await?
        .as_ref()
        .map(session_of)
        .transpose()
}

/// The sealed recording, if there is one.
pub async fn sealed_recording(pool: &PgPool, id: Uuid) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT recording_enc FROM terminal_sessions WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .map(Option::flatten)
}

/// Deletes the recording of one ended session and keeps the session row. One conditional
/// UPDATE: a live session (its checkpoints would write the recording again) and a session
/// without a recording change nothing. `false` then.
pub async fn delete_recording(pool: &PgPool, id: Uuid) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE terminal_sessions SET recording_enc = NULL, recording_truncated = false,
                recording_deleted_at = now()
         WHERE id = $1 AND ended_at IS NOT NULL AND recording_enc IS NOT NULL",
    )
    .bind(id)
    .execute(pool)
    .await?
    .rows_affected()
        > 0)
}

/// Longest retention the setting accepts, in days.
pub const MAX_RETENTION_DAYS: u32 = 3650;

/// Deletes the recordings of sessions that ended more than `days` days ago, keeping the
/// session rows. Returns how many recordings went.
pub async fn expire_recordings(pool: &PgPool, days: u32) -> Result<u64, sqlx::Error> {
    let days = i32::try_from(days.clamp(1, MAX_RETENTION_DAYS)).unwrap_or(i32::MAX);
    Ok(sqlx::query(
        "UPDATE terminal_sessions SET recording_enc = NULL, recording_truncated = false,
                recording_deleted_at = now()
         WHERE ended_at IS NOT NULL AND recording_enc IS NOT NULL
           AND ended_at < now() - make_interval(days => $1)",
    )
    .bind(days)
    .execute(pool)
    .await?
    .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> SecretBox {
        let k = crate::auth::token::random_bytes::<32>().unwrap();
        SecretBox::from_key_bytes(&k).unwrap()
    }

    #[test]
    fn only_a_recently_re_authenticated_owner_passes() {
        assert_eq!(guard(Role::Owner, Some(10.0)), Ok(()));
        assert_eq!(guard(Role::Owner, Some(0.0)), Ok(()));
        assert_eq!(guard(Role::Owner, Some(REAUTH_WINDOW_SECS)), Ok(()));
        assert_eq!(
            guard(Role::Owner, Some(REAUTH_WINDOW_SECS + 0.1)),
            Err(Deny::NeedReauth)
        );
        assert_eq!(guard(Role::Owner, Some(-5.0)), Err(Deny::NeedReauth));
        assert_eq!(guard(Role::Owner, Some(f64::NAN)), Err(Deny::NeedReauth));
        assert_eq!(guard(Role::Owner, None), Err(Deny::NeedReauth));
        for role in [Role::Admin, Role::Viewer] {
            // The role is checked first, so a fresh login never helps a non-owner.
            assert_eq!(guard(role, Some(1.0)), Err(Deny::NotOwner));
            assert_eq!(guard(role, None), Err(Deny::NotOwner));
        }
    }

    #[test]
    fn a_recording_is_asciinema_v2() {
        let mut r = Recorder::new(100, 30, 1_800_000_000, "web@srv");
        r.event(0.5, Stream::Out, b"$ ");
        r.event(1.25, Stream::In, b"ls\r");
        r.event(1.3, Stream::Out, "caf\u{e9}\r\n".as_bytes());
        let text = String::from_utf8(r.cast().to_vec()).unwrap();
        let mut lines = text.lines();
        let h: serde_json::Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(h["version"], 2);
        assert_eq!(h["width"], 100);
        assert_eq!(h["height"], 30);
        assert_eq!(h["timestamp"], 1_800_000_000);
        let ev: Vec<serde_json::Value> = lines.map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(ev.len(), 3);
        assert_eq!(
            (ev[0][0].as_f64(), ev[0][1].as_str(), ev[0][2].as_str()),
            (Some(0.5), Some("o"), Some("$ "))
        );
        assert_eq!(ev[1][1], "i");
        assert_eq!(ev[2][2], "caf\u{e9}\r\n");
        assert!(!r.truncated());
    }

    #[test]
    fn a_character_split_between_chunks_is_kept_whole() {
        let bytes = "\u{e9}".as_bytes(); // two bytes
        let mut r = Recorder::new(80, 24, 0, "t");
        r.event(0.0, Stream::Out, &bytes[..1]);
        r.event(0.1, Stream::Out, &bytes[1..]);
        let text = String::from_utf8(r.cast().to_vec()).unwrap();
        let events: Vec<_> = text.lines().skip(1).collect();
        assert_eq!(events.len(), 1);
        assert!(events[0].contains('\u{e9}') && !events[0].contains('\u{fffd}'));
        // Bytes that are not UTF-8 at all do not stall the stream.
        r.event(0.2, Stream::Out, &[0xff, b'a']);
        assert!(
            String::from_utf8(r.cast().to_vec())
                .unwrap()
                .contains("\u{fffd}a")
        );
    }

    #[test]
    fn a_recording_stops_at_the_cap_and_says_so() {
        let mut r = Recorder::new(80, 24, 0, "t");
        let chunk = vec![b'x'; 64 * 1024];
        for i in 0..200 {
            r.event(f64::from(i), Stream::Out, &chunk);
        }
        assert!(r.truncated());
        assert!(r.cast().len() <= MAX_RECORDING_BYTES);
    }

    #[test]
    fn the_sealed_recording_round_trips_and_hides_the_text() {
        let v = vault();
        let id = Uuid::new_v4();
        let mut r = Recorder::new(80, 24, 0, "t");
        let secret_text = format!("token-{}", Uuid::new_v4());
        r.event(0.0, Stream::Out, secret_text.as_bytes());
        let sealed = r.seal(&v, id).unwrap();
        assert!(
            !sealed
                .windows(secret_text.len())
                .any(|w| w == secret_text.as_bytes()),
            "the stored bytes must not hold the text"
        );
        assert_eq!(open_recording(&v, id, &sealed).unwrap(), r.cast());
        // Bound to the session: another id, another key or a changed byte all fail.
        assert!(open_recording(&v, Uuid::new_v4(), &sealed).is_err());
        assert!(open_recording(&vault(), id, &sealed).is_err());
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(open_recording(&v, id, &bad).is_err());
    }
}
