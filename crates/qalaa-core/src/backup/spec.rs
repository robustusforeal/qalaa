//! What a backup target is, and the checks every name must pass before it is stored or
//! put into a command. The SSH side checks them again before quoting.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Postgres,
    Mysql,
    Volume,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Postgres => "postgres",
            Kind::Mysql => "mysql",
            Kind::Volume => "volume",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "postgres" => Some(Kind::Postgres),
            "mysql" => Some(Kind::Mysql),
            "volume" => Some(Kind::Volume),
            _ => None,
        }
    }

    /// The image a restore drill of this kind runs when the target names none.
    pub fn drill_image(self) -> &'static str {
        match self {
            Kind::Mysql => "mysql:8.4",
            Kind::Postgres | Kind::Volume => "postgres:16-alpine",
        }
    }
}

/// A Docker container or volume name.
pub fn valid_docker_name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// A database, user or environment variable name.
pub fn valid_ident(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A database name or user: also allows `-` and `.`, which real deployments use.
pub fn valid_db_name(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

/// `table` or `schema.table`.
pub fn valid_table(s: &str) -> bool {
    let mut parts = s.split('.');
    let ok = |p: &str| valid_ident(p);
    match (parts.next(), parts.next(), parts.next()) {
        (Some(a), None, None) => ok(a),
        (Some(a), Some(b), None) => ok(a) && ok(b),
        _ => false,
    }
}

/// `repo[:tag]` of the throwaway database image. No digest form, no `@`, no spaces.
pub fn valid_image(s: &str) -> bool {
    s.len() <= 200
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/-:".contains(c))
        && s.matches(':').count() <= 2
        && !s.contains("//")
        && !s.contains("..")
}

/// What to dump. Names are already validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpSpec {
    pub kind: Kind,
    /// Postgres and MySQL: the database container.
    pub container: String,
    pub db_name: String,
    pub db_user: String,
    /// MySQL: the variable inside the container that holds the password.
    pub password_env: String,
    /// Volume: the named docker volume.
    pub volume: String,
    /// Volume: the app container to freeze (`docker pause`) while the volume is copied.
    /// None copies a live volume, which may be inconsistent.
    pub pause_container: Option<String>,
}

/// What a restore drill runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrillSpec {
    pub kind: Kind,
    /// Names the throwaway container.
    pub run_id: String,
    pub image: String,
    /// Postgres: the table whose rows are counted. None means "any user table has rows".
    pub table: Option<String>,
}

/// Where a restore writes: the live database or volume the target was dumped from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreSpec {
    pub kind: Kind,
    pub container: String,
    pub db_name: String,
    pub db_user: String,
    /// MySQL: the variable inside the container that holds the password.
    pub password_env: String,
    /// Volume: the named docker volume whose contents are replaced.
    pub volume: String,
    /// Volume: the app container stopped during the replacement and started again after
    /// it. None when the app has no container.
    pub app_container: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_reject_shell_and_path_tricks() {
        for bad in [
            "", "a b", "a;b", "$(id)", "a/b", "-rf", "a'b", "a\nb", "a`b`",
        ] {
            assert!(!valid_docker_name(bad), "{bad:?}");
            assert!(!valid_ident(bad), "{bad:?}");
            assert!(!valid_db_name(bad), "{bad:?}");
        }
        assert!(valid_docker_name("app_db-1.x"));
        assert!(valid_ident("MYSQL_ROOT_PASSWORD"));
        assert!(valid_db_name("my-db.v2"));
    }

    #[test]
    fn tables_are_one_or_two_plain_parts() {
        assert!(valid_table("users"));
        assert!(valid_table("public.users"));
        assert!(!valid_table("a.b.c"));
        assert!(!valid_table("users; drop table x"));
        assert!(!valid_table("\"users\""));
        assert!(!valid_table(""));
    }

    #[test]
    fn images_are_plain_references() {
        assert!(valid_image("postgres:16-alpine"));
        assert!(valid_image("registry.example:5000/db/pg:16"));
        assert!(!valid_image("postgres@sha256:abc"));
        assert!(!valid_image("-v /:/x"));
        assert!(!valid_image("a b"));
        assert!(!valid_image("Postgres:16"));
    }

    #[test]
    fn kinds_round_trip() {
        for k in [Kind::Postgres, Kind::Mysql, Kind::Volume] {
            assert_eq!(Kind::parse(k.as_str()), Some(k));
        }
    }
}
