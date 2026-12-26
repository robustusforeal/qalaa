//! Managed databases: the engines Qalaa can create in one click and everything that is
//! derived from a name and an engine. Nothing here touches a server or the database.
//!
//! A database is a normal container on the `qalaa` network with a named volume and no
//! published port. Its generated password is kept sealed in the env of a backing app row,
//! the same way every other app secret is, and is shown once when the database is created.

#[cfg(feature = "db")]
pub mod store;

use crate::backup::spec::Kind;
use crate::deploy::AppName;

/// Every i18n key the validators of this module can return. A test checks each exists.
pub const ERROR_KEYS: &[&str] = &["apps.invalid.name", "databases.invalid.engine"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Postgres,
    Mysql,
    Redis,
}

impl Engine {
    pub const ALL: [Engine; 3] = [Engine::Postgres, Engine::Mysql, Engine::Redis];

    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Postgres => "postgres",
            Engine::Mysql => "mysql",
            Engine::Redis => "redis",
        }
    }

    pub fn parse(s: &str) -> Result<Self, &'static str> {
        Engine::ALL
            .into_iter()
            .find(|e| e.as_str() == s)
            .ok_or("databases.invalid.engine")
    }

    /// The official image repository, as the app row stores it.
    pub fn repo(self) -> &'static str {
        match self {
            Engine::Postgres => "postgres",
            Engine::Mysql => "mysql",
            Engine::Redis => "redis",
        }
    }

    /// The tag a digest was resolved from. Shown to the operator; the run is by digest.
    pub fn tag(self) -> &'static str {
        match self {
            Engine::Postgres => "17",
            Engine::Mysql => "8.4",
            Engine::Redis => "7",
        }
    }

    /// Multi-arch index digest of `tag`, resolved on 2026-12-12. Bump both together.
    pub fn digest(self) -> &'static str {
        match self {
            Engine::Postgres => {
                "sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9"
            }
            Engine::Mysql => {
                "sha256:32e5836cf9530d670b55a27114f647c7d6bca27efacb87b47f83b41e7362c378"
            }
            Engine::Redis => {
                "sha256:6b645a37f49b0546582468706b32e71a8b7fbb5ba4583d0f9e27a8004716b738"
            }
        }
    }

    pub fn port(self) -> u16 {
        match self {
            Engine::Postgres => 5432,
            Engine::Mysql => 3306,
            Engine::Redis => 6379,
        }
    }

    /// Where the engine keeps its data inside the container, which is the volume mount.
    pub fn data_dir(self) -> &'static str {
        match self {
            Engine::Postgres => "/var/lib/postgresql/data",
            Engine::Mysql => "/var/lib/mysql",
            Engine::Redis => "/data",
        }
    }

    /// The administrative user an app connects with.
    pub fn user(self) -> &'static str {
        match self {
            Engine::Postgres => "postgres",
            Engine::Mysql => "root",
            Engine::Redis => "",
        }
    }

    /// The variable inside the container that holds the password.
    pub fn password_var(self) -> &'static str {
        match self {
            Engine::Postgres => "POSTGRES_PASSWORD",
            Engine::Mysql => "MYSQL_ROOT_PASSWORD",
            Engine::Redis => "REDIS_PASSWORD",
        }
    }

    /// The backup kind the existing backup code can dump, or `None` (Redis).
    pub fn backup_kind(self) -> Option<Kind> {
        match self {
            Engine::Postgres => Some(Kind::Postgres),
            Engine::Mysql => Some(Kind::Mysql),
            Engine::Redis => None,
        }
    }

    /// Image of the throwaway server a restore drill uses. It must not be older than the
    /// server that made the dump, or `pg_restore` refuses the archive.
    pub fn drill_image(self) -> &'static str {
        match self {
            Engine::Postgres => "postgres:17-alpine",
            Engine::Mysql => "mysql:8.4",
            Engine::Redis => "postgres:16-alpine",
        }
    }

    /// Command run inside the container whose exit status says "accepts connections".
    /// Over TCP on purpose: the temporary server of first-time setup has no listener.
    /// The password comes from the container's own environment, never from this string.
    pub fn ready_script(self, db: &str) -> String {
        match self {
            Engine::Postgres => format!("pg_isready -q -h 127.0.0.1 -U postgres -d {db}"),
            Engine::Mysql => {
                "MYSQL_PWD=\"$MYSQL_ROOT_PASSWORD\" mysqladmin ping -h 127.0.0.1 --silent"
                    .to_owned()
            }
            Engine::Redis => {
                "REDISCLI_AUTH=\"$REDIS_PASSWORD\" redis-cli -h 127.0.0.1 ping | grep -q PONG"
                    .to_owned()
            }
        }
    }

    /// Arguments after the image. Only Redis has any: it reads its password from a config
    /// file written inside the container from the environment, so the password is not in
    /// the argument list either.
    pub fn command(self) -> &'static [&'static str] {
        match self {
            Engine::Redis => &[
                "sh",
                "-c",
                "printf 'requirepass %s\\nappendonly yes\\ndir /data\\n' \"$REDIS_PASSWORD\" \
                 > /tmp/redis.conf && exec redis-server /tmp/redis.conf",
            ],
            _ => &[],
        }
    }

    /// Run the container as this user instead of the image default, when the image would
    /// otherwise start the command as root.
    pub fn run_as(self) -> Option<&'static str> {
        match self {
            Engine::Redis => Some("redis"),
            _ => None,
        }
    }
}

/// Names a database exactly like an app, because the database owns an app row.
pub fn parse_name(s: &str) -> Result<AppName, &'static str> {
    AppName::parse(s)
}

pub fn container_name(name: &str) -> String {
    format!("qalaa-db-{name}")
}

pub fn volume_name(name: &str) -> String {
    format!("qalaa-db-{name}-data")
}

/// The database name inside the engine: the Qalaa name with `-` turned into `_`.
pub fn engine_db_name(name: &str) -> String {
    name.replace('-', "_")
}

/// The container env for a new database.
pub fn env(engine: Engine, name: &str, password: &str) -> Vec<(String, String)> {
    let mut v = vec![(engine.password_var().to_owned(), password.to_owned())];
    match engine {
        Engine::Postgres => v.push(("POSTGRES_DB".into(), engine_db_name(name))),
        Engine::Mysql => v.push(("MYSQL_DATABASE".into(), engine_db_name(name))),
        Engine::Redis => {}
    }
    v
}

/// The URL an app on the `qalaa` network connects to. Pass `None` to mask the password.
/// The password is URL-safe base64, so it needs no escaping.
pub fn connection_string(engine: Engine, name: &str, password: Option<&str>) -> String {
    let pw = password.unwrap_or("****");
    let host = container_name(name);
    let port = engine.port();
    let db = engine_db_name(name);
    match engine {
        Engine::Postgres => format!("postgres://postgres:{pw}@{host}:{port}/{db}"),
        Engine::Mysql => format!("mysql://root:{pw}@{host}:{port}/{db}"),
        Engine::Redis => format!("redis://:{pw}@{host}:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deploy::{Digest, ImageRepo};
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    #[test]
    fn name_follows_the_app_rules() {
        assert!(parse_name("orders-db").is_ok());
        for bad in [
            "",
            "1a",
            "A",
            "a_b",
            "a b",
            "a;b",
            "a$(id)",
            &"a".repeat(41),
        ] {
            assert_eq!(parse_name(bad).err(), Some("apps.invalid.name"), "{bad:?}");
        }
    }

    #[test]
    fn engine_parse_is_exact() {
        assert_eq!(Engine::parse("redis"), Ok(Engine::Redis));
        for bad in ["", "Redis", "mongo", "postgres ", "postgres;id"] {
            assert_eq!(Engine::parse(bad), Err("databases.invalid.engine"));
        }
    }

    #[test]
    fn images_are_pinned_by_valid_digest() {
        for e in Engine::ALL {
            assert!(ImageRepo::parse(e.repo()).is_ok());
            assert!(Digest::parse(e.digest()).is_ok(), "{}", e.as_str());
            assert!(!e.tag().is_empty());
        }
    }

    #[test]
    fn names_are_valid_docker_names_and_distinct() {
        let c = container_name("orders-db");
        let v = volume_name("orders-db");
        assert_eq!(
            (c.as_str(), v.as_str()),
            ("qalaa-db-orders-db", "qalaa-db-orders-db-data")
        );
        assert!(crate::backup::spec::valid_docker_name(&c));
        assert!(crate::backup::spec::valid_docker_name(&v));
        assert_eq!(engine_db_name("orders-db"), "orders_db");
    }

    #[test]
    fn connection_strings_use_the_container_name_and_can_be_masked() {
        let s = connection_string(Engine::Postgres, "orders-db", Some("pw"));
        assert_eq!(
            s,
            "postgres://postgres:pw@qalaa-db-orders-db:5432/orders_db"
        );
        let m = connection_string(Engine::Redis, "cache", None);
        assert_eq!(m, "redis://:****@qalaa-db-cache:6379");
        assert!(!connection_string(Engine::Mysql, "m", None).contains("pw"));
    }

    #[test]
    fn only_postgres_and_mysql_have_a_backup_kind() {
        assert_eq!(Engine::Postgres.backup_kind(), Some(Kind::Postgres));
        assert_eq!(Engine::Mysql.backup_kind(), Some(Kind::Mysql));
        assert_eq!(Engine::Redis.backup_kind(), None);
    }

    #[test]
    fn the_password_is_in_the_env_only_never_in_the_command_or_probe() {
        let secret = format!("pw-{}-value", std::process::id());
        let secret = secret.as_str();
        for e in Engine::ALL {
            let env = env(e, "d", secret);
            assert!(
                env.iter()
                    .any(|(k, v)| k == e.password_var() && v == secret)
            );
            assert!(!e.command().iter().any(|a| a.contains(secret)));
            assert!(!e.ready_script("d").contains(secret));
        }
    }

    #[test]
    fn error_keys_are_translated() {
        let ar = parse(AR_JSON).unwrap();
        let en = parse(EN_JSON).unwrap();
        for k in ERROR_KEYS {
            assert!(ar.contains_key(*k) && en.contains_key(*k), "{k}");
        }
    }
}
