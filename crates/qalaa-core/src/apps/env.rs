//! Editing an app's env vars and secrets after it exists. Values are only ever sealed
//! into `apps.env_enc` (AES-GCM through `SecretBox`). The names and change times sit in
//! `app_env_meta`, which holds no value. Nothing here returns a value to a caller that
//! only wants to display the list.

use std::collections::HashMap;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::apps::{open_env, seal_env};
use crate::auth::AuthError;
use crate::auth::crypto::SecretBox;

/// Every i18n key a validator in this module can return. A test checks each one exists.
pub const ERROR_KEYS: &[&str] = &[
    "secrets.invalid.name",
    "secrets.invalid.value",
    "secrets.too_many",
];

const MAX_NAME: usize = 128;
const MAX_VALUE: usize = 4096;
const MAX_ENTRIES: usize = 100;

/// `^[A-Z_][A-Z0-9_]*$`, at most 128 characters.
pub fn validate_name(name: &str) -> Result<(), &'static str> {
    let ok = (1..=MAX_NAME).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_uppercase() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(())
    } else {
        Err("secrets.invalid.name")
    }
}

/// The env file holds one entry per line, so a value cannot hold a line break or NUL.
pub fn validate_value(value: &str) -> Result<(), &'static str> {
    if value.len() <= MAX_VALUE && !value.contains(['\0', '\r', '\n']) {
        Ok(())
    } else {
        Err("secrets.invalid.value")
    }
}

/// The env with `name` set to `value`: replaced in place, or appended.
pub fn with_var(
    env: &[(String, String)],
    name: &str,
    value: &str,
) -> Result<Vec<(String, String)>, &'static str> {
    validate_name(name)?;
    validate_value(value)?;
    let exists = env.iter().any(|(k, _)| k == name);
    if !exists && env.len() >= MAX_ENTRIES {
        return Err("secrets.too_many");
    }
    let mut out: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| {
            if k == name {
                (k.clone(), value.to_owned())
            } else {
                (k.clone(), v.clone())
            }
        })
        .collect();
    if !exists {
        out.push((name.to_owned(), value.to_owned()));
    }
    Ok(out)
}

/// The env without `name`, or `None` if it was not there.
pub fn without_var(env: &[(String, String)], name: &str) -> Option<Vec<(String, String)>> {
    env.iter()
        .any(|(k, _)| k == name)
        .then(|| env.iter().filter(|(k, _)| k != name).cloned().collect())
}

pub enum Change {
    Set { name: String, value: String },
    Delete { name: String },
}

impl std::fmt::Debug for Change {
    /// Never prints a value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Change::Set { name, .. } => write!(f, "Set({name})"),
            Change::Delete { name } => write!(f, "Delete({name})"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Edited {
    Done,
    NoApp,
    /// Deleting a name the app does not have.
    NoVar,
    /// The i18n key of the validation error.
    Refused(&'static str),
}

#[derive(Debug, thiserror::Error)]
pub enum EnvError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("env crypto error: {0}")]
    Crypto(#[from] AuthError),
}

/// Applies one change. The app row is locked for the whole read, change, write, so two
/// edits at once cannot overwrite each other. Does not redeploy: the new value is used
/// by the next deploy.
pub async fn change_env(
    pool: &PgPool,
    vault: &SecretBox,
    app: Uuid,
    change: &Change,
) -> Result<Edited, EnvError> {
    let mut tx = pool.begin().await?;
    let sealed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT env_enc FROM apps WHERE id = $1 FOR UPDATE")
            .bind(app)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(sealed) = sealed else {
        return Ok(Edited::NoApp);
    };
    let env = open_env(vault, app, &sealed)?;
    let next = match change {
        Change::Set { name, value } => match with_var(&env, name, value) {
            Ok(n) => n,
            Err(key) => return Ok(Edited::Refused(key)),
        },
        Change::Delete { name } => match without_var(&env, name) {
            Some(n) => n,
            None => return Ok(Edited::NoVar),
        },
    };
    sqlx::query("UPDATE apps SET env_enc = $2 WHERE id = $1")
        .bind(app)
        .bind(seal_env(vault, app, &next)?)
        .execute(&mut *tx)
        .await?;
    match change {
        Change::Set { name, .. } => {
            sqlx::query(
                "INSERT INTO app_env_meta (app_id, name) VALUES ($1, $2)
                 ON CONFLICT (app_id, name) DO UPDATE SET changed_at = now()",
            )
            .bind(app)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        }
        Change::Delete { name } => {
            sqlx::query("DELETE FROM app_env_meta WHERE app_id = $1 AND name = $2")
                .bind(app)
                .bind(name)
                .execute(&mut *tx)
                .await?;
        }
    }
    tx.commit().await?;
    Ok(Edited::Done)
}

/// The most text one pasted `.env` may hold.
pub const MAX_PASTE_BYTES: usize = 64 * 1024;

/// Why a pasted `.env` was refused. A line is named by its number, never by its content.
#[derive(Debug, PartialEq, Eq)]
pub enum PasteError {
    Empty,
    TooLarge,
    /// 1-based number of the first line that is not `NAME=value`, has a bad name or value,
    /// or repeats a name.
    Line(usize),
    TooMany,
}

/// Parses a whole pasted `.env`. Each line goes through `parse_env`, so the rules are the
/// ones a new app already follows, plus the upper-case name rule of this page.
pub fn parse_paste(text: &str) -> Result<Vec<(String, String)>, PasteError> {
    if text.len() > MAX_PASTE_BYTES {
        return Err(PasteError::TooLarge);
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let parsed = crate::deploy::parse_env(line).map_err(|_| PasteError::Line(n))?;
        for (k, v) in parsed {
            if validate_name(&k).is_err()
                || validate_value(&v).is_err()
                || out.iter().any(|(e, _)| *e == k)
            {
                return Err(PasteError::Line(n));
            }
            out.push((k, v));
        }
    }
    if out.is_empty() {
        return Err(PasteError::Empty);
    }
    if out.len() > MAX_ENTRIES {
        return Err(PasteError::TooMany);
    }
    Ok(out)
}

/// The env with every pasted entry set: replaced in place, or appended. All or nothing.
pub fn merge_paste(
    env: &[(String, String)],
    pasted: &[(String, String)],
) -> Result<Vec<(String, String)>, &'static str> {
    pasted
        .iter()
        .try_fold(env.to_vec(), |acc, (k, v)| with_var(&acc, k, v))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Imported {
    Done,
    NoApp,
    /// The i18n key of the validation error.
    Refused(&'static str),
}

/// Saves a whole pasted env in one transaction under the app row lock. Any refusal changes
/// nothing. Does not redeploy.
pub async fn import_env(
    pool: &PgPool,
    vault: &SecretBox,
    app: Uuid,
    pasted: &[(String, String)],
) -> Result<Imported, EnvError> {
    let mut tx = pool.begin().await?;
    let sealed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT env_enc FROM apps WHERE id = $1 FOR UPDATE")
            .bind(app)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(sealed) = sealed else {
        return Ok(Imported::NoApp);
    };
    let env = open_env(vault, app, &sealed)?;
    let next = match merge_paste(&env, pasted) {
        Ok(n) => n,
        Err(key) => return Ok(Imported::Refused(key)),
    };
    sqlx::query("UPDATE apps SET env_enc = $2 WHERE id = $1")
        .bind(app)
        .bind(seal_env(vault, app, &next)?)
        .execute(&mut *tx)
        .await?;
    let names: Vec<String> = pasted.iter().map(|(k, _)| k.clone()).collect();
    sqlx::query(
        "INSERT INTO app_env_meta (app_id, name) SELECT $1, n FROM unnest($2::text[]) AS n
         ON CONFLICT (app_id, name) DO UPDATE SET changed_at = now()",
    )
    .bind(app)
    .bind(&names)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Imported::Done)
}

/// Records the names an app was created with, so the page can show when they were set.
pub async fn record_names(pool: &PgPool, app: Uuid, names: &[&str]) -> Result<(), sqlx::Error> {
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    sqlx::query(
        "INSERT INTO app_env_meta (app_id, name) SELECT $1, n FROM unnest($2::text[]) AS n
         ON CONFLICT (app_id, name) DO NOTHING",
    )
    .bind(app)
    .bind(&names)
    .execute(pool)
    .await?;
    Ok(())
}

/// Name to last change time (UTC text). A name set before this table existed is absent.
pub async fn changed_at(pool: &PgPool, app: Uuid) -> Result<HashMap<String, String>, sqlx::Error> {
    sqlx::query(
        "SELECT name, to_char(changed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS at
         FROM app_env_meta WHERE app_id = $1",
    )
    .bind(app)
    .fetch_all(pool)
    .await?
    .iter()
    .map(|r| Ok((r.try_get("name")?, r.try_get("at")?)))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn names_follow_the_upper_snake_rule() {
        for ok in ["A", "_", "_X1", "DB_PASSWORD", &"A".repeat(128)] {
            assert!(validate_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "1A",
            "a",
            "Db",
            "A-B",
            "A B",
            "A=B",
            "A\n",
            "A;B",
            "\u{627}",
            "a1",
            &"A".repeat(129),
        ] {
            assert_eq!(validate_name(bad), Err("secrets.invalid.name"), "{bad:?}");
        }
    }

    #[test]
    fn values_are_capped_and_single_line() {
        assert!(validate_value("").is_ok());
        assert!(validate_value("a=b c").is_ok());
        assert!(validate_value(&"x".repeat(4096)).is_ok());
        for bad in ["a\nb", "a\rb", "a\0b", &"x".repeat(4097)] {
            assert_eq!(validate_value(bad), Err("secrets.invalid.value"));
        }
    }

    #[test]
    fn set_replaces_in_place_or_appends_and_leaves_the_input_alone() {
        let before = env(&[("A", "1"), ("B", "2")]);
        let replaced = with_var(&before, "A", "9").unwrap();
        assert_eq!(replaced, env(&[("A", "9"), ("B", "2")]));
        let added = with_var(&before, "C", "3").unwrap();
        assert_eq!(added, env(&[("A", "1"), ("B", "2"), ("C", "3")]));
        assert_eq!(before, env(&[("A", "1"), ("B", "2")]));
    }

    #[test]
    fn the_entry_cap_blocks_a_new_name_but_not_a_replacement() {
        let full: Vec<(String, String)> = (0..100).map(|i| (format!("K{i}"), "v".into())).collect();
        assert_eq!(with_var(&full, "NEW", "v"), Err("secrets.too_many"));
        assert!(with_var(&full, "K5", "w").is_ok());
    }

    #[test]
    fn delete_removes_only_that_name() {
        let before = env(&[("A", "1"), ("B", "2")]);
        assert_eq!(without_var(&before, "A"), Some(env(&[("B", "2")])));
        assert_eq!(without_var(&before, "Z"), None);
    }

    #[test]
    fn debug_of_a_change_never_shows_the_value() {
        let c = Change::Set {
            name: "DB_PASSWORD".into(),
            value: "hunter2hunter2".into(),
        };
        let shown = format!("{c:?}");
        assert!(shown.contains("DB_PASSWORD") && !shown.contains("hunter2"));
    }

    #[test]
    fn a_paste_is_parsed_line_by_line_and_a_bad_line_is_named_by_number() {
        let ok = parse_paste("# note\nA=1\n\nB=two words\nC=\n").unwrap();
        assert_eq!(ok, env(&[("A", "1"), ("B", "two words"), ("C", "")]));
        for (text, line) in [
            ("A=1\nnot a pair\n", 2),
            ("A=1\nlower=2\n", 2),
            ("A=1\nA=2\n", 2),
            ("1A=1\n", 1),
            ("A=1\n\n\nB-C=3", 4),
        ] {
            assert_eq!(parse_paste(text), Err(PasteError::Line(line)), "{text:?}");
        }
        assert_eq!(parse_paste(""), Err(PasteError::Empty));
        assert_eq!(parse_paste("# only a comment\n"), Err(PasteError::Empty));
        assert_eq!(
            parse_paste(&format!("A={}", "x".repeat(MAX_PASTE_BYTES))),
            Err(PasteError::TooLarge)
        );
    }

    #[test]
    fn a_paste_keeps_the_entry_cap() {
        let many: String = (0..101).map(|i| format!("K{i}=v\n")).collect();
        assert_eq!(parse_paste(&many), Err(PasteError::TooMany));
        let existing: Vec<(String, String)> =
            (0..100).map(|i| (format!("K{i}"), "v".into())).collect();
        // Replacing every existing name fits, one new name does not.
        assert!(merge_paste(&existing, &env(&[("K1", "w")])).is_ok());
        assert_eq!(
            merge_paste(&existing, &env(&[("K1", "w"), ("NEW", "v")])),
            Err("secrets.too_many")
        );
    }

    #[test]
    fn a_paste_merges_in_place_and_leaves_the_input_alone() {
        let before = env(&[("A", "1"), ("B", "2")]);
        let after = merge_paste(&before, &env(&[("B", "9"), ("C", "3")])).unwrap();
        assert_eq!(after, env(&[("A", "1"), ("B", "9"), ("C", "3")]));
        assert_eq!(before, env(&[("A", "1"), ("B", "2")]));
    }

    #[test]
    fn every_error_key_is_translated() {
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for k in ERROR_KEYS {
            assert!(ar.contains_key(*k) && en.contains_key(*k), "{k}");
        }
    }
}
