//! Quick search: query cleanup, LIKE escaping and the three lookups behind the search box.
//! Matching is done in SQL with `ILIKE` and a hard `LIMIT`; the query never reaches SQL as
//! anything but a bound parameter.

/// The longest query we look at, in characters.
pub const MAX_QUERY: usize = 64;
/// The most rows any one lookup returns.
pub const LIMIT: i64 = 5;

/// Trims, drops control characters and cuts the query to `MAX_QUERY` characters.
/// `None` when nothing is left to look for.
pub fn normalize(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let cut: String = cleaned.trim().chars().take(MAX_QUERY).collect();
    let cut = cut.trim().to_owned();
    (!cut.is_empty()).then_some(cut)
}

/// A `LIKE` pattern that finds `q` anywhere. The wildcards `%` and `_` and the escape
/// character are escaped, so a query of `%` finds only a literal percent sign.
pub fn like_pattern(q: &str) -> String {
    let mut p = String::with_capacity(q.len() + 2);
    p.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            p.push('\\');
        }
        p.push(c);
    }
    p.push('%');
    p
}

/// Lower-cases and removes Arabic marks that do not change the word (short vowels and
/// the stretching letter), so a label and a query compare the way a reader sees them.
pub fn fold(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(*c, '\u{064B}'..='\u{065F}' | '\u{0670}' | '\u{0640}'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// True when the folded `hay` holds the folded `q`.
pub fn matches(hay: &str, q: &str) -> bool {
    fold(hay).contains(&fold(q))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHit {
    pub id: uuid::Uuid,
    pub name: String,
    pub host: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppHit {
    pub id: uuid::Uuid,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainHit {
    pub hostname: String,
    pub app_id: uuid::Uuid,
    pub app_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hits {
    pub servers: Vec<ServerHit>,
    pub apps: Vec<AppHit>,
    pub domains: Vec<DomainHit>,
}

#[cfg(feature = "db")]
mod queries {
    use super::{AppHit, DomainHit, LIMIT, ServerHit, like_pattern};
    use sqlx::{PgPool, Row};

    /// `q` is the normalized query.
    pub async fn servers(pool: &PgPool, q: &str) -> Result<Vec<ServerHit>, sqlx::Error> {
        sqlx::query(
            r"SELECT id, name, host FROM servers
              WHERE name ILIKE $1 ESCAPE '\' OR host ILIKE $1 ESCAPE '\'
              ORDER BY name LIMIT $2",
        )
        .bind(like_pattern(q))
        .bind(LIMIT)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| {
            Ok(ServerHit {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
                host: r.try_get("host")?,
            })
        })
        .collect()
    }

    /// `only` limits the answer to those app ids (a limited user), `None` means every app.
    pub async fn apps(
        pool: &PgPool,
        q: &str,
        only: Option<&[uuid::Uuid]>,
    ) -> Result<Vec<AppHit>, sqlx::Error> {
        sqlx::query(
            r"SELECT id, name FROM apps WHERE name ILIKE $1 ESCAPE '\'
              AND ($3::uuid[] IS NULL OR id = ANY($3)) ORDER BY name LIMIT $2",
        )
        .bind(like_pattern(q))
        .bind(LIMIT)
        .bind(only)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| {
            Ok(AppHit {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
            })
        })
        .collect()
    }

    pub async fn domains(
        pool: &PgPool,
        q: &str,
        only: Option<&[uuid::Uuid]>,
    ) -> Result<Vec<DomainHit>, sqlx::Error> {
        sqlx::query(
            r"SELECT d.hostname, a.id AS app_id, a.name AS app_name
              FROM domains d JOIN apps a ON a.id = d.app_id
              WHERE d.hostname ILIKE $1 ESCAPE '\'
              AND ($3::uuid[] IS NULL OR a.id = ANY($3))
              ORDER BY d.hostname LIMIT $2",
        )
        .bind(like_pattern(q))
        .bind(LIMIT)
        .bind(only)
        .fetch_all(pool)
        .await?
        .iter()
        .map(|r| {
            Ok(DomainHit {
                hostname: r.try_get("hostname")?,
                app_id: r.try_get("app_id")?,
                app_name: r.try_get("app_name")?,
            })
        })
        .collect()
    }
}

#[cfg(feature = "db")]
pub use queries::{apps, domains, servers};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_trims_cuts_and_drops_control_characters() {
        assert_eq!(normalize("  web \n"), Some("web".into()));
        assert_eq!(normalize("a\u{0}b\tc"), Some("abc".into()));
        assert_eq!(normalize("   "), None);
        assert_eq!(normalize(""), None);
        let long = "x".repeat(200);
        assert_eq!(normalize(&long).map(|s| s.chars().count()), Some(MAX_QUERY));
        let ar = "خ".repeat(100);
        assert_eq!(normalize(&ar).map(|s| s.chars().count()), Some(MAX_QUERY));
    }

    #[test]
    fn like_wildcards_and_the_escape_character_are_escaped() {
        assert_eq!(like_pattern("web"), "%web%");
        assert_eq!(like_pattern("100%"), "%100\\%%");
        assert_eq!(like_pattern("a_b"), "%a\\_b%");
        assert_eq!(like_pattern("c\\d"), "%c\\\\d%");
    }

    #[test]
    fn fold_ignores_case_and_arabic_marks() {
        assert!(matches("Servers", "SERV"));
        assert!(matches("الخوادم", "خوادم"));
        assert!(matches("الخَوَادِم", "خوادم"));
        assert!(!matches("Apps", "servers"));
    }
}
