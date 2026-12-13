//! Adopting a container that already runs on a server: the app row is written and nothing
//! else. The container is never stopped, renamed or relabelled. The app starts with an
//! empty env, and its first deploy replaces the container (see `deploy_flow`).

use sqlx::PgPool;
use uuid::Uuid;

use crate::apps::NewApp;
use crate::deploy::AppName;

#[derive(Debug, PartialEq, Eq)]
pub enum AdoptOutcome {
    /// The app exists now, under this name.
    Adopted(String),
    /// An app of this server already has this container as its current one.
    AlreadyAdopted,
    /// The derived name is taken, also after adding a suffix.
    DuplicateName,
    NoServer,
}

/// An app name from a container name: lowercase, hyphens for everything else, a letter
/// first, at most 40 characters. Always passes `AppName::parse`.
pub fn app_name_for(container: &str) -> String {
    let mut out = String::new();
    for c in container.to_ascii_lowercase().chars() {
        let c = if c.is_ascii_lowercase() || c.is_ascii_digit() {
            c
        } else {
            '-'
        };
        if c != '-' || !out.ends_with('-') {
            out.push(c);
        }
    }
    let core = out.trim_matches('-');
    let mut name = if core.starts_with(|c: char| c.is_ascii_lowercase()) {
        core.to_owned()
    } else {
        format!("app-{core}")
    };
    name.truncate(40);
    let name = name.trim_end_matches('-').to_owned();
    if AppName::parse(&name).is_ok() {
        name
    } else {
        "app".to_owned()
    }
}

/// The name with four characters of the app id, for when the plain one is taken.
fn suffixed(name: &str, id: Uuid) -> String {
    let head = name.get(..35).unwrap_or(name).trim_end_matches('-');
    format!("{head}-{}", &id.simple().to_string()[..4])
}

enum Insert {
    Done,
    Already,
    NameTaken,
    NoServer,
}

async fn insert(
    pool: &PgPool,
    a: &NewApp<'_>,
    name: &str,
    container: &str,
) -> Result<Insert, sqlx::Error> {
    // One statement, so two adoptions of the same container cannot both succeed.
    let r = sqlx::query(
        "INSERT INTO apps (id, name, server_id, image_repo, pinned_digest, internal_port,
                           health_path, env_enc, current_container)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9
         WHERE NOT EXISTS (SELECT 1 FROM apps WHERE server_id = $3 AND current_container = $9)",
    )
    .bind(a.id)
    .bind(name)
    .bind(a.server_id)
    .bind(a.image_repo)
    .bind(a.digest)
    .bind(i32::from(a.port))
    .bind(a.health_path)
    .bind(a.env_enc)
    .bind(container)
    .execute(pool)
    .await;
    match r {
        Ok(done) if done.rows_affected() == 0 => Ok(Insert::Already),
        Ok(_) => Ok(Insert::Done),
        Err(e) => match e.as_database_error() {
            Some(d) if d.is_unique_violation() => Ok(Insert::NameTaken),
            Some(d) if d.is_foreign_key_violation() => Ok(Insert::NoServer),
            _ => Err(e),
        },
    }
}

/// Registers `container` as an app. `a.name` is ignored: the name comes from the
/// container name. Only the database is written.
pub async fn adopt_app(
    pool: &PgPool,
    a: &NewApp<'_>,
    container: &str,
) -> Result<AdoptOutcome, sqlx::Error> {
    let plain = app_name_for(container);
    let mut name = plain.clone();
    for attempt in 0..2 {
        match insert(pool, a, &name, container).await? {
            Insert::Done => return Ok(AdoptOutcome::Adopted(name)),
            Insert::Already => return Ok(AdoptOutcome::AlreadyAdopted),
            Insert::NoServer => return Ok(AdoptOutcome::NoServer),
            Insert::NameTaken if attempt == 0 => name = suffixed(&plain, a.id),
            Insert::NameTaken => {}
        }
    }
    Ok(AdoptOutcome::DuplicateName)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_derived_valid_and_bounded() {
        assert_eq!(app_name_for("Web_App.1"), "web-app-1");
        assert_eq!(app_name_for("my--db"), "my-db");
        assert_eq!(app_name_for("9lives"), "app-9lives");
        assert_eq!(app_name_for("a-"), "a");
        let long = format!("x{}", "ab_".repeat(40));
        let n = app_name_for(&long);
        assert!(n.len() <= 40 && !n.ends_with('-'));
        for c in ["web", "0", "7-", "A.B_C", &long, "a_._b"] {
            assert!(AppName::parse(&app_name_for(c)).is_ok(), "{c:?}");
        }
    }

    #[test]
    fn the_suffixed_name_is_valid_and_fits() {
        let id = Uuid::from_u128(0xabcd_0000_0000_0000_0000_0000_0000_0000);
        let n = suffixed(&"a".repeat(40), id);
        assert_eq!(n.len(), 40);
        assert!(n.ends_with("-abcd") && AppName::parse(&n).is_ok());
        assert_eq!(suffixed("web", id), "web-abcd");
    }
}
