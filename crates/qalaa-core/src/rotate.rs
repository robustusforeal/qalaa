//! Key rotation: opens every sealed column with the old key and seals it again with the new
//! one, in one transaction (`qalaa-web rotate-key`). A row that already opens with the new
//! key counts as done, so a run that was cut off can simply be run again. Nothing here prints
//! or returns a value, only counts.

use sqlx::PgPool;

use crate::apps;
use crate::audit::{self, AuditEvent, Outcome};
use crate::auth::AuthError;
use crate::auth::crypto::SecretBox;
use crate::backup::records as backups;
use crate::build::store as builds;
use crate::monitor::channels::{self, Kind};
use crate::oidc;
use crate::outgoing;
use crate::proxy::dns_store;
use crate::terminal;

/// The audit action of a rotation that was written.
pub const ACTION: &str = "key.rotate";

/// One sealed column and how to rebuild the associated data it was sealed with.
struct Column {
    table: &'static str,
    /// Primary key column, read as text.
    pk: &'static str,
    /// Postgres type of the key, to compare it again as the right type.
    pk_type: &'static str,
    column: &'static str,
    /// The associated data of the row with this key, `None` when the key is not valid.
    aad: fn(&str) -> Option<Vec<u8>>,
}

fn uuid_of(key: &str) -> Option<uuid::Uuid> {
    uuid::Uuid::parse_str(key).ok()
}

/// Every column that holds a value sealed by `SecretBox`. A new sealed column belongs here;
/// `rotate_key_columns_cover_every_enc_column` fails until it is added.
const COLUMNS: [Column; 13] = [
    Column {
        table: "users",
        pk: "id",
        pk_type: "uuid",
        column: "totp_secret_enc",
        aad: |k| uuid_of(k).map(|u| u.as_bytes().to_vec()),
    },
    Column {
        table: "apps",
        pk: "id",
        pk_type: "uuid",
        column: "env_enc",
        aad: |k| uuid_of(k).map(apps::env_aad),
    },
    Column {
        table: "registries",
        pk: "id",
        pk_type: "uuid",
        column: "password_enc",
        aad: |k| uuid_of(k).map(|u| builds::aad("registry", u)),
    },
    Column {
        table: "app_build_config",
        pk: "app_id",
        pk_type: "uuid",
        column: "hook_secret_enc",
        aad: |k| uuid_of(k).map(|u| builds::aad("hook-secret", u)),
    },
    Column {
        table: "app_build_config",
        pk: "app_id",
        pk_type: "uuid",
        column: "deploy_key_enc",
        aad: |k| uuid_of(k).map(|u| builds::aad("deploy-key", u)),
    },
    Column {
        table: "backup_storage",
        pk: "singleton",
        pk_type: "boolean",
        column: "access_key_enc",
        aad: |_| Some(backups::aad("access")),
    },
    Column {
        table: "backup_storage",
        pk: "singleton",
        pk_type: "boolean",
        column: "secret_key_enc",
        aad: |_| Some(backups::aad("secret")),
    },
    Column {
        table: "alert_webhook",
        pk: "singleton",
        pk_type: "boolean",
        column: "secret_enc",
        aad: |_| Some(crate::monitor::store::WEBHOOK_AAD.to_vec()),
    },
    Column {
        table: "alert_channels",
        pk: "kind",
        pk_type: "text",
        column: "secret_enc",
        aad: |k| Kind::parse(k).map(channels::aad),
    },
    Column {
        table: "outgoing_webhooks",
        pk: "id",
        pk_type: "uuid",
        column: "secret_enc",
        aad: |k| uuid_of(k).map(outgoing::aad),
    },
    Column {
        table: "oidc_settings",
        pk: "singleton",
        pk_type: "boolean",
        column: "client_secret_enc",
        aad: |_| Some(oidc::store::SECRET_AAD.to_vec()),
    },
    Column {
        table: "terminal_sessions",
        pk: "id",
        pk_type: "uuid",
        column: "recording_enc",
        aad: |k| uuid_of(k).map(terminal::aad),
    },
    Column {
        table: "dns_provider",
        pk: "singleton",
        pk_type: "boolean",
        column: "token_enc",
        aad: |_| Some(dns_store::TOKEN_AAD.to_vec()),
    },
];

/// The tables of [`COLUMNS`], each once.
const TABLES: [&str; 11] = [
    "users",
    "apps",
    "registries",
    "app_build_config",
    "backup_storage",
    "alert_webhook",
    "alert_channels",
    "outgoing_webhooks",
    "oidc_settings",
    "terminal_sessions",
    "dns_provider",
];

/// What a run does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Opens every row and counts. Writes nothing.
    Check,
    /// Re-seals and commits.
    Rotate,
}

/// Which rows a run looks at. A real run always uses `All`; the tests use `Only`, because
/// their database is shared with other tests whose rows are sealed under other keys.
#[derive(Debug, Clone, Copy)]
pub enum Scope<'a> {
    All,
    /// Rows whose key, as text, is in the list.
    Only(&'a [String]),
}

/// The rows of one column, by how they opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Count {
    /// `table.column`.
    pub name: String,
    /// Opened with the old key: re-sealed, or in a check, would be.
    pub rotated: u64,
    /// Already open with the new key and left alone.
    pub current: u64,
    /// Opened with neither key.
    pub failed: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum RotateError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("sealing failed")]
    Seal(#[from] AuthError),
    /// Names the columns, never a value. Nothing was written.
    #[error("rows that open with neither key: {0}. Nothing was changed")]
    Unreadable(String),
}

/// Opens every sealed row with `old` (or `new`, when a run already moved it), and in
/// [`Mode::Rotate`] re-seals the old ones with `new`. One transaction holds the tables
/// locked against writers, so a failure anywhere leaves every row as it was. The audit row
/// `key.rotate` commits with the rows and holds counts only.
pub async fn rotate(
    pool: &PgPool,
    old: &SecretBox,
    new: &SecretBox,
    mode: Mode,
    scope: Scope<'_>,
) -> Result<Vec<Count>, RotateError> {
    let write = mode == Mode::Rotate;
    let only = match scope {
        Scope::All => None,
        Scope::Only(keys) => Some(keys),
    };
    let mut tx = pool.begin().await?;
    if write {
        for table in TABLES {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "LOCK TABLE {table} IN SHARE ROW EXCLUSIVE MODE"
            )))
            .execute(&mut *tx)
            .await?;
        }
    }
    let mut counts = Vec::with_capacity(COLUMNS.len());
    for col in &COLUMNS {
        counts.push(rotate_column(&mut tx, col, old, new, write, only).await?);
    }
    let failed: Vec<String> = counts
        .iter()
        .filter(|c| c.failed > 0)
        .map(|c| format!("{} ({})", c.name, c.failed))
        .collect();
    if !failed.is_empty() {
        // Dropping the transaction rolls every re-seal back.
        return Err(RotateError::Unreadable(failed.join(", ")));
    }
    if write {
        let detail: serde_json::Map<String, serde_json::Value> = counts
            .iter()
            .map(|c| (c.name.clone(), serde_json::Value::from(c.rotated)))
            .collect();
        let ev = AuditEvent {
            actor_kind: "system",
            actor_id: "host-cli".to_owned(),
            actor_role: None,
            action: ACTION.to_owned(),
            resource: "key".to_owned(),
            outcome: Outcome::Success,
            detail: serde_json::json!({ "rotated": detail }),
        };
        audit::append(&mut *tx, &ev).await?;
        tx.commit().await?;
    } else {
        tx.rollback().await?;
    }
    Ok(counts)
}

async fn rotate_column(
    tx: &mut sqlx::PgConnection,
    col: &Column,
    old: &SecretBox,
    new: &SecretBox,
    write: bool,
    only: Option<&[String]>,
) -> Result<Count, RotateError> {
    let Column {
        table,
        pk,
        pk_type,
        column,
        aad,
    } = col;
    let mut count = Count {
        name: format!("{table}.{column}"),
        rotated: 0,
        current: 0,
        failed: 0,
    };
    // Keys first, then one row at a time: a column of recordings never sits in memory whole.
    let keys: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {pk}::text FROM {table} WHERE {column} IS NOT NULL \
         AND ($1::text[] IS NULL OR {pk}::text = ANY($1)) ORDER BY 1"
    )))
    .bind(only)
    .fetch_all(&mut *tx)
    .await?;
    for key in keys {
        let sealed: Vec<u8> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT {column} FROM {table} WHERE {pk} = $1::text::{pk_type}"
        )))
        .bind(&key)
        .fetch_one(&mut *tx)
        .await?;
        let Some(aad) = aad(&key) else {
            count.failed += 1;
            continue;
        };
        if let Ok(plain) = old.open(&sealed, &aad) {
            if write {
                let resealed = new.seal(&plain, &aad)?;
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "UPDATE {table} SET {column} = $1 WHERE {pk} = $2::text::{pk_type}"
                )))
                .bind(resealed)
                .bind(&key)
                .execute(&mut *tx)
                .await?;
            }
            count.rotated += 1;
        } else if new.open(&sealed, &aad).is_ok() {
            count.current += 1;
        } else {
            count.failed += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every `*_enc` column the migrations create must be in `COLUMNS`, so a new sealed
    /// column cannot be forgotten by a rotation.
    #[test]
    fn rotate_key_columns_cover_every_enc_column() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut found = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let sql = std::fs::read_to_string(entry.unwrap().path()).unwrap();
            let mut table = "";
            for line in sql.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("CREATE TABLE ") {
                    table = rest.split([' ', '(']).next().unwrap_or("");
                }
                let name = line.split_whitespace().next().unwrap_or("");
                if name.ends_with("_enc") && !line.starts_with("--") && line.contains("BYTEA") {
                    found.insert(format!("{table}.{name}"));
                }
            }
        }
        let listed: std::collections::BTreeSet<String> = COLUMNS
            .iter()
            .map(|c| format!("{}.{}", c.table, c.column))
            .collect();
        assert_eq!(found, listed);
    }

    #[test]
    fn tables_list_matches_the_columns() {
        let from_columns: std::collections::BTreeSet<&str> =
            COLUMNS.iter().map(|c| c.table).collect();
        let listed: std::collections::BTreeSet<&str> = TABLES.into_iter().collect();
        assert_eq!(from_columns, listed);
    }

    #[test]
    fn associated_data_is_rebuilt_from_the_key() {
        let id = uuid::Uuid::new_v4();
        let key = id.to_string();
        let aad_of = |table: &str, column: &str, key: &str| {
            let c = COLUMNS
                .iter()
                .find(|c| c.table == table && c.column == column)
                .unwrap();
            (c.aad)(key)
        };
        assert_eq!(
            aad_of("users", "totp_secret_enc", &key).unwrap(),
            id.as_bytes()
        );
        assert_eq!(aad_of("apps", "env_enc", &key), Some(apps::env_aad(id)));
        assert_eq!(
            aad_of("alert_channels", "secret_enc", "slack"),
            Some(b"alert-channel:slack".to_vec())
        );
        assert_eq!(
            aad_of("backup_storage", "access_key_enc", "true"),
            Some(b"backup-storage:access".to_vec())
        );
        // A key that is not valid for its table cannot open anything.
        assert_eq!(aad_of("apps", "env_enc", "not-a-uuid"), None);
        assert_eq!(
            aad_of("alert_channels", "secret_enc", "carrier-pigeon"),
            None
        );
    }
}
