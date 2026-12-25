//! Shell commands for backups and restore drills. Every dynamic part is checked with the
//! same predicates the panel uses when it saves a target, and then single-quoted. No
//! password is ever put in a command: a MySQL password is read by the database container
//! from its own environment (only the variable's name is sent), and the restore drill
//! database accepts local connections without one inside a container that has no network.

use qalaa_core::backup::spec::{
    DrillSpec, DumpSpec, Kind, RestoreSpec, valid_db_name, valid_docker_name, valid_ident,
    valid_image, valid_table,
};
use qalaa_core::runtime::RuntimeError;

use crate::cmd::quote;

/// Image of the helper container that archives and lists a volume.
pub const VOLUME_IMAGE: &str = "alpine:3";

fn bad(what: &str) -> RuntimeError {
    RuntimeError::Command(format!("refused unsafe {what}"))
}

fn docker_name(s: &str, what: &str) -> Result<String, RuntimeError> {
    if valid_docker_name(s) {
        Ok(quote(s))
    } else {
        Err(bad(what))
    }
}

fn db_name(s: &str, what: &str) -> Result<String, RuntimeError> {
    if valid_db_name(s) {
        Ok(quote(s))
    } else {
        Err(bad(what))
    }
}

/// Exit status of a volume command that found no such volume.
pub const VOLUME_MISSING_EXIT: u32 = 66;

/// `docker run -v name:...` creates a missing volume, so ask first and stop.
fn require_volume(quoted: &str) -> String {
    format!("docker volume inspect {quoted} >/dev/null || exit {VOLUME_MISSING_EXIT}; ")
}

/// The command whose stdout is the dump. Its exit status is the dump's.
pub fn dump(spec: &DumpSpec) -> Result<String, RuntimeError> {
    match spec.kind {
        Kind::Postgres => Ok(format!(
            "docker exec {} pg_dump -Fc -w -U {} -d {}",
            docker_name(&spec.container, "container name")?,
            db_name(&spec.db_user, "database user")?,
            db_name(&spec.db_name, "database name")?,
        )),
        Kind::Mysql => {
            if !valid_ident(&spec.password_env) {
                return Err(bad("variable name"));
            }
            // The inner script runs inside the container, where the variable lives. The
            // user and database arrive as positional parameters, never inside the script.
            let inner = format!(
                "MYSQL_PWD=\"${}\" exec mysqldump --single-transaction --no-tablespaces -u \"$1\" \"$2\"",
                spec.password_env
            );
            Ok(format!(
                "docker exec {} sh -c {} sh {} {}",
                docker_name(&spec.container, "container name")?,
                quote(&inner),
                db_name(&spec.db_user, "database user")?,
                db_name(&spec.db_name, "database name")?,
            ))
        }
        Kind::Volume => {
            let volume = docker_name(&spec.volume, "volume name")?;
            let exists = require_volume(&volume);
            let tar = format!(
                "docker run --rm --network none -v {volume}:/data:ro {VOLUME_IMAGE} tar -C /data -czf - ."
            );
            match &spec.pause_container {
                None => Ok(format!("{exists}{tar}")),
                // The trap runs on the server, so the app is resumed on every way out,
                // including a dropped connection. Its exit status is the tar's, unless the
                // app cannot be resumed (tried twice): then the backup fails, not hides it.
                // An app that is already stopped (a failed restore leaves it so) has nothing
                // to pause, so its safety copy can still be taken.
                Some(c) => {
                    let c = docker_name(c, "container name")?;
                    Ok(format!(
                        "{exists}s=$(docker inspect -f '{{{{.State.Status}}}}' {c}) || exit 1; \
                         case \"$s\" in exited|created) ;; \
                         *) docker pause {c} >/dev/null || exit 1; \
                         trap 'docker unpause {c} >/dev/null 2>&1 || docker unpause {c} >/dev/null 2>&1 || exit 1' EXIT HUP INT TERM;; \
                         esac; {tar}"
                    ))
                }
            }
        }
    }
}

/// Reads the backup from stdin into the live database or volume. Postgres:
/// `--single-transaction` makes it all or nothing and `--exit-on-error` makes the first
/// problem the exit status. `--clean --if-exists` replaces what is there. Volume: the app
/// is stopped, the contents are replaced, and the app is started again only if that
/// worked; on a failure it stays stopped, because the volume may be half written.
pub fn restore(spec: &RestoreSpec) -> Result<String, RuntimeError> {
    match spec.kind {
        Kind::Postgres => restore_postgres(spec),
        Kind::Volume => restore_volume(spec),
        Kind::Mysql => restore_mysql(spec),
    }
}

fn restore_volume(spec: &RestoreSpec) -> Result<String, RuntimeError> {
    let volume = docker_name(&spec.volume, "volume name")?;
    let app = spec
        .app_container
        .as_deref()
        .map(|c| docker_name(c, "container name"))
        .transpose()?;
    let stop = app.as_ref().map_or(String::new(), |c| {
        format!("docker stop {c} >/dev/null || exit 1; ")
    });
    let start = app
        .as_ref()
        .map_or(String::new(), |c| format!("; docker start {c} >/dev/null"));
    let exists = require_volume(&volume);
    Ok(format!(
        "{exists}{stop}docker run --rm -i --network none -v {volume}:/data {VOLUME_IMAGE} sh -c \
         'find /data -mindepth 1 -delete && tar -xzf - -C /data' || exit 1{start}"
    ))
}

fn restore_postgres(spec: &RestoreSpec) -> Result<String, RuntimeError> {
    Ok(format!(
        "docker exec -i {} pg_restore -w -U {} -d {} --clean --if-exists --no-owner \
         --no-privileges --single-transaction --exit-on-error",
        docker_name(&spec.container, "container name")?,
        db_name(&spec.db_user, "database user")?,
        db_name(&spec.db_name, "database name")?,
    ))
}

/// `--binary-mode` also switches off the client's own commands, so nothing in a dump can
/// run a program. MySQL commits table changes as it goes: this is not all or nothing.
fn restore_mysql(spec: &RestoreSpec) -> Result<String, RuntimeError> {
    if !valid_ident(&spec.password_env) {
        return Err(bad("variable name"));
    }
    let inner = format!(
        "MYSQL_PWD=\"${}\" exec mysql --binary-mode -u \"$1\" \"$2\"",
        spec.password_env
    );
    Ok(format!(
        "docker exec -i {} sh -c {} sh {} {}",
        docker_name(&spec.container, "container name")?,
        quote(&inner),
        db_name(&spec.db_user, "database user")?,
        db_name(&spec.db_name, "database name")?,
    ))
}

fn drill_container(run_id: &str) -> Result<String, RuntimeError> {
    let name = format!("qalaa-drill-{run_id}");
    if valid_docker_name(&name) {
        Ok(name)
    } else {
        Err(bad("drill name"))
    }
}

fn image(spec: &DrillSpec) -> Result<String, RuntimeError> {
    if valid_image(&spec.image) {
        Ok(quote(&spec.image))
    } else {
        Err(bad("image"))
    }
}

/// Starts the throwaway database. No network, no published port, no password: nothing
/// outside the container can reach it, and it holds a copy that is deleted afterwards.
pub fn drill_start(spec: &DrillSpec) -> Result<String, RuntimeError> {
    let env = match spec.kind {
        Kind::Mysql => "-e MYSQL_ALLOW_EMPTY_PASSWORD=yes -e MYSQL_DATABASE=drill",
        Kind::Postgres | Kind::Volume => "-e POSTGRES_HOST_AUTH_METHOD=trust",
    };
    Ok(format!(
        "docker run -d --name {} --network none --label qalaa.drill=true {env} {}",
        quote(&drill_container(&spec.run_id)?),
        image(spec)?,
    ))
}

/// Exit 0 once the real server (not the one that runs during first-time setup, which
/// has no TCP listener) accepts connections, or 1 after about a minute.
pub fn drill_wait(spec: &DrillSpec) -> Result<String, RuntimeError> {
    let n = quote(&drill_container(&spec.run_id)?);
    // MySQL takes longer to initialize an empty data directory.
    let (tries, ready) = match spec.kind {
        Kind::Mysql => (180, "mysqladmin ping -h 127.0.0.1 -u root --silent"),
        Kind::Postgres | Kind::Volume => (90, "pg_isready -q -h 127.0.0.1 -U postgres"),
    };
    Ok(format!(
        "i=0; while [ $i -lt {tries} ]; do \
         docker exec {n} {ready} >/dev/null && exit 0; \
         i=$((i+1)); sleep 1; done; exit 1"
    ))
}

/// Reads the dump from stdin. `--exit-on-error` makes the first problem the exit status.
pub fn drill_restore(spec: &DrillSpec) -> Result<String, RuntimeError> {
    let load = match spec.kind {
        Kind::Mysql => "mysql --binary-mode -u root drill",
        Kind::Postgres | Kind::Volume => {
            "pg_restore -U postgres -d postgres --no-owner --no-privileges --exit-on-error"
        }
    };
    Ok(format!(
        "docker exec -i {} {load}",
        quote(&drill_container(&spec.run_id)?),
    ))
}

/// Prints one number: the rows of the configured table, or the number of user tables.
pub fn drill_count(spec: &DrillSpec) -> Result<String, RuntimeError> {
    let mysql = spec.kind == Kind::Mysql;
    let sql = match &spec.table {
        Some(t) => {
            if !valid_table(t) {
                return Err(bad("table name"));
            }
            let q = if mysql { '`' } else { '"' };
            let quoted: Vec<String> = t.split('.').map(|p| format!("{q}{p}{q}")).collect();
            format!("SELECT count(*) FROM {}", quoted.join("."))
        }
        None if mysql => {
            "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'drill'".to_owned()
        }
        None => "SELECT count(*) FROM information_schema.tables \
                 WHERE table_schema NOT IN ('pg_catalog', 'information_schema')"
            .to_owned(),
    };
    let client = if mysql {
        "mysql -u root -N -B -D drill -e"
    } else {
        "psql -U postgres -d postgres -tAX -c"
    };
    Ok(format!(
        "docker exec {} {client} {}",
        quote(&drill_container(&spec.run_id)?),
        quote(&sql),
    ))
}

/// Always run, even after a failure. Also removes the container's anonymous volumes.
pub fn drill_cleanup(spec: &DrillSpec) -> Result<String, RuntimeError> {
    Ok(format!(
        "docker rm -f -v {}",
        quote(&drill_container(&spec.run_id)?)
    ))
}

/// Lists a volume archive from stdin, one entry per line.
pub fn volume_list() -> String {
    format!("docker run --rm -i --network none {VOLUME_IMAGE} tar -tz")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(kind: Kind) -> DumpSpec {
        DumpSpec {
            kind,
            container: "app-db".into(),
            db_name: "app".into(),
            db_user: "postgres".into(),
            password_env: "MYSQL_ROOT_PASSWORD".into(),
            volume: "app_data".into(),
            pause_container: None,
        }
    }

    fn drill() -> DrillSpec {
        DrillSpec {
            kind: Kind::Postgres,
            run_id: "0a1b2c3d".into(),
            image: "postgres:16-alpine".into(),
            table: Some("public.users".into()),
        }
    }

    const HOSTILE: &[&str] = &[
        "a; rm -rf /",
        "$(id)",
        "`id`",
        "a' ; id ; '",
        "a\nb",
        "a && b",
        "a b",
        "-v /:/host",
        "../x",
    ];

    #[test]
    fn every_dump_field_refuses_hostile_values() {
        for h in HOSTILE {
            for kind in [Kind::Postgres, Kind::Mysql, Kind::Volume] {
                let mut s = spec(kind);
                s.container = (*h).into();
                assert_eq!(
                    dump(&s).is_err(),
                    kind != Kind::Volume,
                    "{h:?} container {kind:?}"
                );
                let mut s = spec(kind);
                s.db_name = (*h).into();
                assert_eq!(dump(&s).is_err(), kind != Kind::Volume, "{h:?} db {kind:?}");
                let mut s = spec(kind);
                s.db_user = (*h).into();
                assert_eq!(
                    dump(&s).is_err(),
                    kind != Kind::Volume,
                    "{h:?} user {kind:?}"
                );
                let mut s = spec(kind);
                s.volume = (*h).into();
                assert_eq!(
                    dump(&s).is_err(),
                    kind == Kind::Volume,
                    "{h:?} volume {kind:?}"
                );
            }
            let mut s = spec(Kind::Mysql);
            s.password_env = (*h).into();
            assert!(dump(&s).is_err(), "{h:?} variable");
        }
    }

    #[test]
    fn dump_commands_have_the_expected_shape() {
        assert_eq!(
            dump(&spec(Kind::Postgres)).unwrap(),
            "docker exec 'app-db' pg_dump -Fc -w -U 'postgres' -d 'app'"
        );
        assert_eq!(
            dump(&spec(Kind::Volume)).unwrap(),
            "docker volume inspect 'app_data' >/dev/null || exit 66; \
             docker run --rm --network none -v 'app_data':/data:ro alpine:3 tar -C /data -czf - ."
        );
    }

    #[test]
    fn mysql_sends_the_name_of_the_password_variable_and_never_a_value() {
        let c = dump(&spec(Kind::Mysql)).unwrap();
        assert!(c.contains("MYSQL_PWD=\"$MYSQL_ROOT_PASSWORD\""));
        assert!(!c.contains("MYSQL_PWD=x"));
        // user and database are positional parameters, outside the inner script
        assert!(c.ends_with(" sh 'postgres' 'app'"));
    }

    #[test]
    fn no_command_carries_a_secret_or_a_published_port() {
        let d = drill();
        for c in [
            drill_start(&d).unwrap(),
            drill_wait(&d).unwrap(),
            drill_restore(&d).unwrap(),
            drill_count(&d).unwrap(),
            drill_cleanup(&d).unwrap(),
        ] {
            assert!(!c.contains("PASSWORD=") && !c.contains(" -p "), "{c}");
        }
        assert!(drill_start(&d).unwrap().contains("--network none"));
    }

    #[test]
    fn drill_commands_are_checked_and_quoted() {
        let mut d = drill();
        d.run_id = "x; id".into();
        assert!(drill_start(&d).is_err() && drill_cleanup(&d).is_err());
        let mut d = drill();
        d.image = "a b".into();
        assert!(drill_start(&d).is_err());
        let mut d = drill();
        d.table = Some("t; drop table x".into());
        assert!(drill_count(&d).is_err());
        let d = drill();
        let c = drill_count(&d).unwrap();
        assert!(c.contains("count(*) FROM \"public\".\"users\""));
        assert!(
            drill_cleanup(&d)
                .unwrap()
                .starts_with("docker rm -f -v 'qalaa-drill-")
        );
    }

    #[test]
    fn database_restores_are_checked_and_postgres_is_all_or_nothing() {
        let mut r = RestoreSpec {
            kind: Kind::Postgres,
            container: "app-db".into(),
            db_name: "app".into(),
            db_user: "postgres".into(),
            password_env: String::new(),
            volume: String::new(),
            app_container: None,
        };
        let c = restore(&r).unwrap();
        assert!(c.starts_with("docker exec -i 'app-db' pg_restore -w -U 'postgres' -d 'app'"));
        assert!(c.contains("--single-transaction") && c.contains("--exit-on-error"));
        for h in HOSTILE {
            let mut x = r.clone();
            x.container = (*h).into();
            assert!(restore(&x).is_err(), "{h:?}");
            let mut x = r.clone();
            x.db_name = (*h).into();
            assert!(restore(&x).is_err(), "{h:?}");
            let mut x = r.clone();
            x.db_user = (*h).into();
            assert!(restore(&x).is_err(), "{h:?}");
        }
        r.kind = Kind::Mysql;
        r.password_env = "MYSQL_ROOT_PASSWORD".into();
        let c = restore(&r).unwrap();
        assert!(c.starts_with("docker exec -i 'app-db' sh -c "));
        assert!(c.contains("mysql --binary-mode") && c.ends_with(" sh 'postgres' 'app'"));
        for h in HOSTILE {
            for field in 0..4 {
                let mut x = r.clone();
                *[
                    &mut x.container,
                    &mut x.db_name,
                    &mut x.db_user,
                    &mut x.password_env,
                ][field] = (*h).into();
                assert!(restore(&x).is_err(), "{h:?} {field}");
            }
        }
    }

    #[test]
    fn a_paused_volume_dump_resumes_the_app_on_every_way_out() {
        let mut s = spec(Kind::Volume);
        s.pause_container = Some("shop-1".into());
        let c = dump(&s).unwrap();
        assert!(c.starts_with("docker volume inspect 'app_data' >/dev/null || exit 66; "));
        assert!(c.contains("docker pause 'shop-1' >/dev/null || exit 1; trap "));
        assert!(c.contains("docker unpause 'shop-1'") && c.contains("EXIT HUP INT TERM"));
        assert!(c.ends_with("tar -C /data -czf - ."));
        // A stopped app is not paused, and an app that cannot be resumed fails the backup.
        assert!(c.contains("exited|created) ;;"));
        assert!(c.contains("unpause 'shop-1' >/dev/null 2>&1 || exit 1'"));
        for h in HOSTILE {
            s.pause_container = Some((*h).into());
            assert!(dump(&s).is_err(), "{h:?}");
        }
    }

    #[test]
    fn a_volume_restore_stops_replaces_and_starts_the_app() {
        let mut r = RestoreSpec {
            kind: Kind::Volume,
            container: String::new(),
            db_name: String::new(),
            db_user: String::new(),
            password_env: String::new(),
            volume: "app_data".into(),
            app_container: Some("shop-1".into()),
        };
        let c = restore(&r).unwrap();
        assert!(c.starts_with(
            "docker volume inspect 'app_data' >/dev/null || exit 66; \
             docker stop 'shop-1' >/dev/null || exit 1; docker run --rm -i"
        ));
        assert!(c.contains("--network none -v 'app_data':/data alpine:3 sh -c"));
        assert!(c.ends_with("|| exit 1; docker start 'shop-1' >/dev/null"));
        r.app_container = None;
        let c = restore(&r).unwrap();
        assert!(c.starts_with("docker volume inspect 'app_data'") && !c.contains("docker stop"));
        for h in HOSTILE {
            let mut x = r.clone();
            x.volume = (*h).into();
            assert!(restore(&x).is_err(), "{h:?} volume");
            let mut x = r.clone();
            x.app_container = Some((*h).into());
            assert!(restore(&x).is_err(), "{h:?} container");
        }
    }

    #[test]
    fn without_a_table_the_check_counts_user_tables() {
        let mut d = drill();
        d.table = None;
        assert!(
            drill_count(&d)
                .unwrap()
                .contains("information_schema.tables")
        );
    }
}
