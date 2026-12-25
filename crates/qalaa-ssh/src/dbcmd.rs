//! Shell commands for managed databases. Names are checked with the same predicates the
//! panel uses and then single-quoted. The password travels on stdin into a mode-600 env
//! file on the server's tmpfs, exactly like an app env: it is in no argument list, and the
//! readiness probe reads it from the container's own environment.

use qalaa_core::backup::spec::{valid_docker_name, valid_ident};
use qalaa_core::database::{Engine, container_name, engine_db_name, volume_name};
use qalaa_core::runtime::RuntimeError;

use crate::cmd::{NETWORK, Start, image, quote};
use crate::{SHORT, SshDocker};

/// Exit status of the start script for "a volume with this name already exists".
const EXIT_VOLUME_EXISTS: u32 = 97;

/// What to start. `env` holds the generated password.
pub struct DbRun<'a> {
    pub engine: Engine,
    pub name: &'a str,
    pub env: &'a [(String, String)],
}

pub enum StartError {
    /// Nothing was started: reusing old data would silently ignore the new password.
    VolumeExists,
    Failed(RuntimeError),
}

fn bad(what: &str) -> RuntimeError {
    RuntimeError::Command(format!("refused unsafe {what}"))
}

fn names(name: &str) -> Result<(String, String), RuntimeError> {
    let (c, v) = (container_name(name), volume_name(name));
    if valid_docker_name(&c) && valid_docker_name(&v) && !name.is_empty() {
        Ok((quote(&c), quote(&v)))
    } else {
        Err(bad("database name"))
    }
}

pub fn start(run: &DbRun<'_>) -> Result<Start, RuntimeError> {
    let (c, v) = names(run.name)?;
    let e = run.engine;
    let img = image(&format!("{}@{}", e.repo(), e.digest()))?;
    let mut stdin = Vec::new();
    for (k, val) in run.env {
        let key_ok = valid_ident(k);
        if !key_ok || val.contains(['\n', '\r', '\0']) {
            return Err(bad("environment entry"));
        }
        stdin.extend_from_slice(format!("{k}={val}\n").as_bytes());
    }
    let user = e
        .run_as()
        .map_or_else(String::new, |u| format!("--user {} ", quote(u)));
    let args: String = e
        .command()
        .iter()
        .map(|a| format!(" {}", quote(a)))
        .collect();
    let file = quote(&format!("/dev/shm/qalaa-db-{}.env", run.name));
    // No -p: the database is reachable only from containers on the shared network.
    // A failed start is cleaned up here, on the server, where it is known that neither the
    // container nor the volume existed before. The panel, which may only have seen the
    // connection drop, never removes them for a failed start. Absence is read from a listing:
    // a listing that fails ends the script, where a failed `inspect` would look like "absent".
    let script = format!(
        "f={file}; umask 077; trap 'rm -f \"$f\"' EXIT; cat > \"$f\" || exit 1; \
         vs=$(docker volume ls -q -f name={v}) || exit; \
         if printf '%s\\n' \"$vs\" | grep -qx {v}; then exit {EXIT_VOLUME_EXISTS}; fi; \
         cs=$(docker ps -a --format '{{{{.Names}}}}' -f name={c}) || exit; \
         if printf '%s\\n' \"$cs\" | grep -qx {c}; then echo 'the container name is already in use' >&2; exit 125; fi; \
         docker network inspect {NETWORK} >/dev/null 2>&1 || docker network create {NETWORK} >/dev/null || exit; \
         docker run -d --name {c} --network {NETWORK} --restart unless-stopped \
         --label qalaa.managed=true --label qalaa.database={engine} \
         -v {v}:{data} {user}--env-file \"$f\" {img}{args} || \
         {{ rc=$?; docker rm -f {c} >/dev/null 2>&1; docker volume rm {v} >/dev/null 2>&1; exit $rc; }}",
        engine = e.as_str(),
        data = quote(e.data_dir()),
    );
    Ok(Start { script, stdin })
}

/// Exit 0 once the engine inside the container accepts connections.
pub fn ready(engine: Engine, name: &str) -> Result<String, RuntimeError> {
    let (c, _) = names(name)?;
    let db = engine_db_name(name);
    if !valid_ident(&db) {
        return Err(bad("database name"));
    }
    Ok(format!(
        "docker exec {c} sh -c {}",
        quote(&engine.ready_script(&db))
    ))
}

pub fn volume_rm(name: &str) -> Result<String, RuntimeError> {
    let (_, v) = names(name)?;
    Ok(format!("docker volume rm {v}"))
}

impl SshDocker {
    /// Creates the volume and starts the container. The image must already be pulled.
    pub async fn db_start(&self, run: &DbRun<'_>) -> Result<(), StartError> {
        let s = start(run).map_err(StartError::Failed)?;
        let out = self
            .exec(&s.script, Some(&s.stdin), SHORT)
            .await
            .map_err(StartError::Failed)?;
        match out.code {
            Some(0) => Ok(()),
            Some(EXIT_VOLUME_EXISTS) => Err(StartError::VolumeExists),
            Some(code) => Err(StartError::Failed(RuntimeError::Command(format!(
                "exit status {code}: {}",
                crate::tail(&out.stderr, 300)
            )))),
            None => Err(StartError::Failed(RuntimeError::Command(
                "no exit status".into(),
            ))),
        }
    }

    /// One probe. A failed probe is `false`, only a refused command is an error.
    pub async fn db_ready(&self, engine: Engine, name: &str) -> Result<bool, RuntimeError> {
        let cmd = ready(engine, name)?;
        Ok(self.exec(&cmd, None, SHORT).await?.code == Some(0))
    }

    /// Deletes the data volume. The container must be gone first.
    pub async fn db_volume_remove(&self, name: &str) -> Result<(), RuntimeError> {
        self.run(&volume_rm(name)?).await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "Zx9-very_secret_Pw0rd";

    fn run(engine: Engine, name: &str) -> Result<Start, RuntimeError> {
        let env = vec![(engine.password_var().to_owned(), SECRET.to_owned())];
        start(&DbRun {
            engine,
            name,
            env: &env,
        })
    }

    #[test]
    fn the_secret_is_on_stdin_only_never_in_the_command() {
        for e in Engine::ALL {
            let s = run(e, "orders-db").unwrap();
            assert!(!s.script.contains(SECRET), "{e:?}");
            assert!(String::from_utf8(s.stdin).unwrap().contains(SECRET));
            assert!(!ready(e, "orders-db").unwrap().contains(SECRET));
        }
    }

    #[test]
    fn no_port_is_published_and_the_volume_and_network_are_used() {
        for e in Engine::ALL {
            let s = run(e, "d1").unwrap().script;
            assert!(!s.contains(" -p ") && !s.contains("--publish"), "{e:?}");
            assert!(s.contains("--network 'qalaa'") || s.contains("--network qalaa"));
            assert!(s.contains("'qalaa-db-d1-data'"));
            assert!(s.contains("--env-file \"$f\""));
            assert!(s.contains("@sha256:"), "run by digest");
        }
    }

    #[test]
    fn redis_runs_unprivileged_with_its_password_read_from_the_env() {
        let s = run(Engine::Redis, "cache").unwrap().script;
        assert!(s.contains("--user 'redis'"));
        assert!(s.contains("REDIS_PASSWORD"));
        let p = run(Engine::Postgres, "pg").unwrap().script;
        assert!(!p.contains("--user"));
    }

    /// Runs the start script with `docker` replaced by a shell function that reports every
    /// call, so what a failed start removes can be seen.
    #[cfg(target_os = "linux")]
    fn start_with_fake_docker(name: &str, fake: &str) -> (Option<i32>, String) {
        let script = run(Engine::Postgres, name).unwrap().script;
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "exec 3>&2; docker() {{ echo \"docker $*\" >&3; {fake}; }}; {script}"
            ))
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_start_removes_only_what_it_created() {
        let gone = |log: &str| log.contains("docker rm ") || log.contains("docker volume rm ");

        let kept = r#"case "$1 $2" in "volume ls") echo qalaa-db-kept-data;; esac"#;
        let (code, log) = start_with_fake_docker("kept", kept);
        assert_eq!(code, i32::try_from(EXIT_VOLUME_EXISTS).ok());
        assert!(!gone(&log), "{log}");

        let taken = r#"case "$1" in ps) echo qalaa-db-taken;; esac"#;
        let (code, log) = start_with_fake_docker("taken", taken);
        assert_eq!(code, Some(125));
        assert!(log.contains("already in use") && !gone(&log), "{log}");

        // Docker cannot say what exists, or the env file cannot be written: nothing is removed.
        for broken in [
            r#"case "$1 $2" in "volume ls") return 1;; esac; if [ "$1" = run ]; then return 7; fi"#,
            r#"if [ "$1" = ps ] || [ "$1" = run ]; then return 7; fi"#,
        ] {
            let (code, log) = start_with_fake_docker("unsure", broken);
            assert!(code != Some(0) && !gone(&log), "{log}");
            assert!(!log.contains("docker run"), "{log}");
        }
        let (code, log) = start_with_fake_docker("nofile", "true; }; cat() { return 1");
        assert!(code == Some(1) && !gone(&log), "{log}");

        let (code, log) =
            start_with_fake_docker("broken", r#"if [ "$1" = run ]; then return 7; fi"#);
        assert_eq!(code, Some(7));
        assert!(log.contains("docker rm -f qalaa-db-broken\n"), "{log}");
        assert!(
            log.contains("docker volume rm qalaa-db-broken-data\n"),
            "{log}"
        );

        let (code, log) = start_with_fake_docker("fine", "true");
        assert_eq!(code, Some(0));
        assert!(!gone(&log), "{log}");
    }

    #[test]
    fn hostile_names_and_env_are_refused() {
        for h in [
            "a; rm -rf /",
            "$(id)",
            "`id`",
            "a' ; id ; '",
            "a b",
            "a\nb",
            "-v/x",
            "",
        ] {
            assert!(run(Engine::Postgres, h).is_err(), "{h:?}");
            assert!(ready(Engine::Postgres, h).is_err(), "{h:?}");
            assert!(volume_rm(h).is_err(), "{h:?}");
        }
        let bad_env = vec![("A;B".to_owned(), "x".to_owned())];
        let r = start(&DbRun {
            engine: Engine::Redis,
            name: "ok",
            env: &bad_env,
        });
        assert!(r.is_err());
        let nl = vec![("A".to_owned(), "x\ny".to_owned())];
        assert!(
            start(&DbRun {
                engine: Engine::Redis,
                name: "ok",
                env: &nl
            })
            .is_err()
        );
    }

    #[test]
    fn volume_remove_and_probe_have_the_expected_shape() {
        assert_eq!(
            volume_rm("orders-db").unwrap(),
            "docker volume rm 'qalaa-db-orders-db-data'"
        );
        let p = ready(Engine::Postgres, "orders-db").unwrap();
        assert!(p.starts_with("docker exec 'qalaa-db-orders-db' sh -c "));
        assert!(p.contains("orders_db"));
    }
}
