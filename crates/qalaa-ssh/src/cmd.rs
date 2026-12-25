//! Builds the shell commands run on a managed server. Every dynamic part is checked
//! against an allow-list first and then single-quoted, so no value can end the word it
//! is in. Secrets never appear here: they travel on stdin, see `start`.

use qalaa_core::deploy::{ContainerSpec, Digest, HealthTarget, ImageRepo};
use qalaa_core::limits::{parse_cpus, parse_memory};
use qalaa_core::runtime::RuntimeError;
use qalaa_core::volumes::{Mount, parse_mount_path, valid_docker_volume};

/// Exit status the health script uses for "the container is not running".
pub const EXIT_GONE: u32 = 99;
/// The container answered with a status the app does not accept. The status is on stdout.
pub const EXIT_BAD_STATUS: u32 = 96;

fn bad(what: &str) -> RuntimeError {
    RuntimeError::Command(format!("refused unsafe {what}"))
}

/// POSIX single quoting. The result is one shell word with the exact bytes of `s`.
pub fn quote(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('\'');
    for c in s.chars() {
        if c == '\'' {
            o.push_str("'\\''");
        } else {
            o.push(c);
        }
    }
    o.push('\'');
    o
}

pub fn valid_container(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

fn container(name: &str) -> Result<String, RuntimeError> {
    if valid_container(name) {
        Ok(quote(name))
    } else {
        Err(bad("container name"))
    }
}

pub(crate) fn image(reference: &str) -> Result<String, RuntimeError> {
    let (repo, digest) = reference.split_once('@').ok_or_else(|| bad("image"))?;
    ImageRepo::parse(repo).map_err(|_| bad("image"))?;
    Digest::parse(digest).map_err(|_| bad("image"))?;
    Ok(quote(reference))
}

pub fn pull(reference: &str) -> Result<String, RuntimeError> {
    Ok(format!("docker pull {}", image(reference)?))
}

pub fn stop(name: &str) -> Result<String, RuntimeError> {
    Ok(format!("docker stop -t 30 {}", container(name)?))
}

pub fn remove(name: &str) -> Result<String, RuntimeError> {
    Ok(format!("docker rm -f {}", container(name)?))
}

pub fn restart(name: &str) -> Result<String, RuntimeError> {
    Ok(format!("docker restart -t 30 {}", container(name)?))
}

pub fn logs(name: &str, tail: u32) -> Result<String, RuntimeError> {
    Ok(format!("docker logs --tail {tail} {}", container(name)?))
}

/// Lines shown by default and at most, for the logs page.
pub const LOG_TAIL_DEFAULT: u32 = 200;
pub const LOG_TAIL_MAX: u32 = 2000;

/// The `tail` query value: absent or empty gives the default, otherwise plain digits
/// from 1 to `LOG_TAIL_MAX`. Anything else is refused (None).
pub fn parse_tail(raw: Option<&str>) -> Option<u32> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some(LOG_TAIL_DEFAULT);
    };
    if s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|n| (1..=LOG_TAIL_MAX).contains(n))
}

/// The last `tail` lines with timestamps, stdout and stderr in one stream.
pub fn logs_view(name: &str, tail: u32) -> Result<String, RuntimeError> {
    if !(1..=LOG_TAIL_MAX).contains(&tail) {
        return Err(bad("log length"));
    }
    Ok(format!(
        "docker logs --tail {tail} --timestamps {} 2>&1",
        container(name)?
    ))
}

/// The newest `tail` lines of the last `since_secs` seconds, with timestamps. Both numbers are
/// bounded here and printed as digits; the search text is never part of the command.
pub fn logs_since(name: &str, since_secs: u32, tail: u32) -> Result<String, RuntimeError> {
    if !(1..=LOG_SINCE_MAX_SECS).contains(&since_secs) || !(1..=LOG_TAIL_MAX).contains(&tail) {
        return Err(bad("log range"));
    }
    Ok(format!(
        "docker logs --since {since_secs}s --tail {tail} --timestamps {} 2>&1",
        container(name)?
    ))
}

/// The widest window `logs_since` accepts: one day.
pub const LOG_SINCE_MAX_SECS: u32 = 24 * 3600;

/// New output only, until the connection is closed.
pub fn logs_follow(name: &str) -> Result<String, RuntimeError> {
    Ok(format!(
        "docker logs --follow --tail 0 --timestamps {} 2>&1",
        container(name)?
    ))
}

/// An interactive shell in a running container, for a channel that has a PTY. The only
/// dynamic part is the container name, validated and quoted. The inner command is fixed.
pub fn exec_shell(name: &str) -> Result<String, RuntimeError> {
    Ok(format!(
        "docker exec -it {} sh -c {}",
        container(name)?,
        quote("command -v bash >/dev/null 2>&1 && exec bash || exec sh")
    ))
}

/// Names of the running containers, one per line.
pub const LIST_RUNNING: &str = "docker ps --format '{{.Names}}'";

/// Name, image, the `qalaa.managed` label, published ports and status of every
/// running container, tab separated.
pub const LIST_ALL: &str = "docker ps --format '{{.Names}}\t{{.Image}}\t{{.Label \"qalaa.managed\"}}\t{{.Ports}}\t{{.Status}}'";

/// Go templates for `inspect_adopt`: exposed ports, mount destinations (a tmpfs holds
/// nothing to lose), repo digests of the image, image id.
const FMT_PORTS: &str = "{{range $p, $v := .Config.ExposedPorts}}{{println $p}}{{end}}";
const FMT_MOUNTS: &str =
    "{{range .Mounts}}{{if ne .Type \"tmpfs\"}}{{println .Destination}}{{end}}{{end}}";
const FMT_DIGESTS: &str = "{{range .RepoDigests}}{{println .}}{{end}}";
const FMT_IMAGE: &str = "{{.Image}}";

/// Read only. Prints `@@ports` and the exposed ports of one container, `@@mounts` and
/// where it has volumes or host directories mounted, then `@@digests`
/// and the repo digests of its image. Any failing step ends the script with its status.
/// The only dynamic part is the container name, validated and quoted.
pub fn inspect_adopt(name: &str) -> Result<String, RuntimeError> {
    Ok(format!(
        "set -e; n={}; echo '@@ports'; docker inspect --format {} \"$n\"; \
         echo '@@mounts'; docker inspect --format {} \"$n\"; \
         echo '@@digests'; img=$(docker inspect --format {} \"$n\"); \
         docker image inspect --format {} \"$img\"",
        container(name)?,
        quote(FMT_PORTS),
        quote(FMT_MOUNTS),
        quote(FMT_IMAGE),
        quote(FMT_DIGESTS),
    ))
}

/// A command and the bytes to send on its stdin.
pub struct Start {
    pub script: String,
    pub stdin: Vec<u8>,
}

/// The env goes to a file on the server's tmpfs, created with mode 600 from stdin, read
/// once by `docker run --env-file` and deleted straight away, even if the run fails. The
/// values are in neither argv nor the process list.
pub fn start(spec: &ContainerSpec) -> Result<Start, RuntimeError> {
    let name = container(&spec.name)?;
    let img = image(&spec.image)?;
    let mut stdin = Vec::new();
    for (k, v) in &spec.env {
        let key_ok = !k.is_empty()
            && k.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !key_ok || v.contains(['\n', '\r', '\0']) {
            return Err(bad("environment entry"));
        }
        stdin.extend_from_slice(format!("{k}={v}\n").as_bytes());
    }
    let limits = limit_flags(&spec.memory, &spec.cpus)?;
    let (create_volumes, volume_flags) = mount_parts(&spec.mounts)?;
    let file = quote(&format!("/dev/shm/qalaa-{}.env", spec.name));
    // The shared network lets the proxy reach the container by name.
    let script = format!(
        "f={file}; umask 077; cat > \"$f\" && \
         {{ docker network inspect {NETWORK} >/dev/null 2>&1 || docker network create {NETWORK} >/dev/null; }} && \
         {create_volumes}docker run -d --name {name} --network {NETWORK} --restart unless-stopped \
         {limits}--label qalaa.managed=true {volume_flags}--env-file \"$f\" {img}; rc=$?; rm -f \"$f\"; exit $rc"
    );
    Ok(Start { script, stdin })
}

/// Volume creation steps and `-v` flags (each with a trailing space), both empty without mounts.
/// Creating first means the volume exists, and is owned by Qalaa, before the container
/// starts; `docker volume create` of an existing volume is a no-op, so every deploy and a
/// rollback mount the same data. The name and the path are re-checked here against strict
/// allow-lists (a `qalaa-` volume, an absolute plain container path that is not `/`, `/proc`,
/// `/sys`, `/dev` or the runtime state), so they hold no character the shell reads and are
/// written as they are. A host path or bind mount cannot pass the volume check.
fn mount_parts(mounts: &[Mount]) -> Result<(String, String), RuntimeError> {
    let mut create = String::new();
    let mut flags = String::new();
    for m in mounts {
        if !valid_docker_volume(&m.volume) || parse_mount_path(&m.path).is_err() {
            return Err(bad("volume mount"));
        }
        create.push_str(&format!("docker volume create {} >/dev/null && ", m.volume));
        flags.push_str(&format!("-v {}:{} ", m.volume, m.path));
    }
    Ok((create, flags))
}

/// `--memory` and `--cpus` flags (with a trailing space), empty when nothing is limited.
/// The values are parsed again here, so a bad one never gets into the command even if a
/// caller skipped validation.
fn limit_flags(memory: &str, cpus: &str) -> Result<String, RuntimeError> {
    let memory = parse_memory(memory).map_err(|_| bad("memory limit"))?;
    let cpus = parse_cpus(cpus).map_err(|_| bad("cpu limit"))?;
    let mut f = String::new();
    if !memory.is_empty() {
        f.push_str(&format!("--memory {} ", quote(&memory)));
    }
    if !cpus.is_empty() {
        f.push_str(&format!("--cpus {} ", quote(&cpus)));
    }
    Ok(f)
}

/// The Docker network every managed container and the proxy share.
pub const NETWORK: &str = "qalaa";

/// A relative path made of plain segments only: no absolute path, no `..`, nothing the
/// shell would treat specially. The paths used today are constants, this is defence in depth.
fn rel_path(p: &str) -> Result<String, RuntimeError> {
    let ok = (1..=128).contains(&p.len())
        && !p.starts_with('/')
        && p.split('/').all(|s| {
            !s.is_empty()
                && s != "."
                && s != ".."
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        });
    if ok { Ok(quote(p)) } else { Err(bad("path")) }
}

/// Writes stdin to `path` through a temp file in the same directory and an atomic
/// rename. The temp file is removed if anything fails. The file is owner-only (mode 600):
/// it holds password hashes, and the proxy runs as the user the panel logs in as.
pub fn write_file(path: &str, content: &[u8]) -> Result<Start, RuntimeError> {
    let p = rel_path(path)?;
    let script = format!(
        "p={p}; mkdir -p \"$(dirname \"$p\")\" && umask 077 && cat > \"$p.tmp\" && \
         mv -f \"$p.tmp\" \"$p\" || {{ rm -f \"$p.tmp\"; exit 1; }}"
    );
    Ok(Start {
        script,
        stdin: content.to_vec(),
    })
}

/// Exit status of `read_file` when the file does not exist.
pub const EXIT_MISSING: u32 = 3;

pub fn read_file(path: &str) -> Result<String, RuntimeError> {
    let p = rel_path(path)?;
    Ok(format!(
        "p={p}; if [ -f \"$p\" ]; then cat \"$p\"; else exit {EXIT_MISSING}; fi"
    ))
}

/// Exit 0 while the container runs.
pub fn running(name: &str) -> Result<String, RuntimeError> {
    let n = container(name)?;
    Ok(format!(
        "st=$(docker inspect -f '{{{{.State.Running}}}}' {n}) && [ \"$st\" = true ]"
    ))
}

/// Reads the container address from Docker and probes it from the host with curl.
/// Exit 0 is healthy, `EXIT_GONE` means the container is not running, `EXIT_BAD_STATUS`
/// means it answered with a status outside `t.expect` (printed on stdout), any other
/// code means no answer at all.
pub fn health(name: &str, t: &HealthTarget) -> Result<String, RuntimeError> {
    let n = container(name)?;
    if !t.path.starts_with('/')
        || !t
            .path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._~-".contains(c))
    {
        return Err(bad("health path"));
    }
    Ok(format!(
        "st=$(docker inspect -f '{{{{.State.Running}}}}' {n}) || exit {EXIT_GONE}; \
         [ \"$st\" = true ] || exit {EXIT_GONE}; \
         ip=$(docker inspect -f '{{{{range .NetworkSettings.Networks}}}}{{{{.IPAddress}}}}{{{{end}}}}' {n}) \
         || exit {EXIT_GONE}; \
         [ -n \"$ip\" ] || exit 98; \
         code=$(curl -sS -m 3 -o /dev/null -w '%{{http_code}}' \"http://$ip:{port}\"{path}) \
         || exit 97; \
         case \"$code\" in {pat}) exit 0;; esac; echo \"$code\"; exit {EXIT_BAD_STATUS}",
        port = t.port,
        path = quote(&t.path),
        pat = t.expect.shell_pattern(),
    ))
}

#[cfg(test)]
mod tests {
    use qalaa_core::deploy::Expect;

    #[test]
    fn tail_is_defaulted_bounded_and_digits_only() {
        assert_eq!(parse_tail(None), Some(200));
        assert_eq!(parse_tail(Some("  ")), Some(200));
        assert_eq!(parse_tail(Some("1")), Some(1));
        assert_eq!(parse_tail(Some("2000")), Some(2000));
        for bad in ["0", "2001", "-5", "1e3", "+5", "abc", "99999999999", "5;id"] {
            assert_eq!(parse_tail(Some(bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn the_adopt_inspect_is_read_only_quoted_and_refuses_bad_names() {
        let s = inspect_adopt("web-1").unwrap();
        assert!(s.starts_with("set -e; n='web-1';"));
        assert!(s.contains("docker inspect --format") && s.contains("docker image inspect"));
        for write in [
            "docker stop",
            "docker rm",
            "docker rename",
            "docker run",
            "label",
        ] {
            assert!(!s.contains(write), "{write}");
        }
        for bad in ["a; id", "$(id)", "", "-rf", "a b", "`id`"] {
            assert!(inspect_adopt(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn log_commands_are_quoted_and_refuse_bad_input() {
        assert_eq!(
            logs_view("web-1", 200).unwrap(),
            "docker logs --tail 200 --timestamps 'web-1' 2>&1"
        );
        assert_eq!(
            logs_follow("web-1").unwrap(),
            "docker logs --follow --tail 0 --timestamps 'web-1' 2>&1"
        );
        assert!(logs_view("web-1", 0).is_err());
        assert!(logs_view("web-1", 2001).is_err());
        for bad in ["a; id", "$(id)", "", "-rf", "a b"] {
            assert!(logs_view(bad, 10).is_err(), "{bad:?}");
            assert!(logs_follow(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_log_search_command_holds_only_numbers_and_a_quoted_name() {
        assert_eq!(
            logs_since("web-1", 3600, 2000).unwrap(),
            "docker logs --since 3600s --tail 2000 --timestamps 'web-1' 2>&1"
        );
        for (secs, tail) in [(0, 10), (LOG_SINCE_MAX_SECS + 1, 10), (60, 0), (60, 2001)] {
            assert!(logs_since("web-1", secs, tail).is_err(), "{secs} {tail}");
        }
        for bad in ["a; id", "$(id)", "", "-rf", "a b"] {
            assert!(logs_since(bad, 60, 10).is_err(), "{bad:?}");
        }
    }
    use super::*;

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// Splits a shell word made only of single-quoted runs and `\'` back into its bytes.
    /// Anything else (a bare metacharacter) makes the word unsafe and returns None.
    fn unquote(w: &str) -> Option<String> {
        let mut out = String::new();
        let mut rest = w;
        while !rest.is_empty() {
            if let Some(r) = rest.strip_prefix("\\'") {
                out.push('\'');
                rest = r;
            } else {
                let r = rest.strip_prefix('\'')?;
                let end = r.find('\'')?;
                out.push_str(&r[..end]);
                rest = &r[end + 1..];
            }
        }
        Some(out)
    }

    fn hostile() -> Vec<&'static str> {
        vec![
            "a; rm -rf /",
            "$(id)",
            "`id`",
            "a' ; id ; '",
            "a\nb",
            "a && b",
            "a | b",
            "a > /etc/passwd",
            "${IFS}x",
            "\"; id; \"",
            "-v /:/host",
            "",
        ]
    }

    #[test]
    fn quote_always_yields_exactly_one_inert_word() {
        for s in hostile().into_iter().chain(["plain", "it's", "''", "a b"]) {
            let q = quote(s);
            assert_eq!(unquote(&q).as_deref(), Some(s), "{s:?} -> {q}");
        }
    }

    #[test]
    fn hostile_container_names_and_images_are_refused() {
        for h in hostile() {
            assert!(stop(h).is_err(), "{h:?}");
            assert!(remove(h).is_err());
            assert!(restart(h).is_err());
            assert!(logs(h, 10).is_err());
            assert!(exec_shell(h).is_err());
            assert!(pull(h).is_err());
            assert!(pull(&format!("{h}@{DIGEST}")).is_err());
            assert!(pull(&format!("ghcr.io/a/b@{h}")).is_err());
            assert!(
                health(
                    h,
                    &HealthTarget {
                        port: 80,
                        path: "/".into(),
                        expect: Expect::Ok2xx3xx,
                    }
                )
                .is_err()
            );
            assert!(
                health(
                    "ok",
                    &HealthTarget {
                        port: 80,
                        path: h.into(),
                        expect: Expect::Ok2xx3xx,
                    }
                )
                .is_err()
            );
        }
        assert!(pull("ghcr.io/a/b:latest").is_err(), "a tag is not a digest");
    }

    #[test]
    fn good_commands_have_the_exact_expected_shape() {
        assert_eq!(
            pull(&format!("ghcr.io/a/b@{DIGEST}")).unwrap(),
            format!("docker pull 'ghcr.io/a/b@{DIGEST}'")
        );
        assert_eq!(
            stop("qalaa-web-1a2b").unwrap(),
            "docker stop -t 30 'qalaa-web-1a2b'"
        );
        assert_eq!(
            restart("qalaa-web-1a2b").unwrap(),
            "docker restart -t 30 'qalaa-web-1a2b'"
        );
        assert_eq!(logs("c1", 50).unwrap(), "docker logs --tail 50 'c1'");
        assert_eq!(
            exec_shell("web-1").unwrap(),
            "docker exec -it 'web-1' sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'"
        );
        let h = health(
            "c1",
            &HealthTarget {
                port: 8080,
                path: "/healthz".into(),
                expect: Expect::Ok2xx,
            },
        )
        .unwrap();
        assert!(h.contains("'{{.State.Running}}'"));
        assert!(h.contains("\"http://$ip:8080\"'/healthz')"));
        assert!(h.contains("case \"$code\" in 2??) exit 0;; esac;"));
        let both = health(
            "c1",
            &HealthTarget {
                port: 80,
                path: "/".into(),
                expect: Expect::Ok2xx3xx,
            },
        )
        .unwrap();
        assert!(both.contains("in 2??|3??) exit 0;;"));
        assert!(both.ends_with("exit 96"));
    }

    fn spec(env: Vec<(&str, &str)>) -> ContainerSpec {
        ContainerSpec {
            name: "qalaa-web-1a2b3c4d".into(),
            image: format!("ghcr.io/a/b@{DIGEST}"),
            env: env
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
            memory: String::new(),
            cpus: String::new(),
            mounts: Vec::new(),
        }
    }

    fn mount(volume: &str, path: &str) -> Mount {
        Mount {
            volume: volume.into(),
            path: path.into(),
        }
    }

    #[test]
    fn a_mount_creates_the_volume_first_and_is_mounted_by_name() {
        let none = start(&spec(vec![])).unwrap().script;
        assert!(!none.contains("-v ") && !none.contains("volume create"));
        let mut s = spec(vec![]);
        s.mounts = vec![mount("qalaa-blog-data", "/data")];
        let script = start(&s).unwrap().script;
        assert!(
            script.contains("-v qalaa-blog-data:/data --env-file"),
            "{script}"
        );
        let create = script
            .find("docker volume create qalaa-blog-data >/dev/null")
            .unwrap();
        assert!(create < script.find("docker run").unwrap());
    }

    #[test]
    fn unsafe_mounts_never_reach_the_command() {
        for (v, p) in [
            ("blog-data", "/data"),
            ("qalaa-blog-data;rm", "/data"),
            ("/srv/data", "/data"),
            ("qalaa-blog-data", "data"),
            ("qalaa-blog-data", "/"),
            ("qalaa-blog-data", "/proc"),
            ("qalaa-blog-data", "/var/run/docker.sock"),
            ("qalaa-blog-data", "/a/../b"),
            ("qalaa-blog-data", "/a b"),
        ] {
            let mut s = spec(vec![]);
            s.mounts = vec![mount(v, p)];
            assert!(start(&s).is_err(), "{v} {p}");
        }
    }

    #[test]
    fn limits_are_flags_only_when_set_and_bad_values_are_refused() {
        let none = start(&spec(vec![])).unwrap().script;
        assert!(!none.contains("--memory") && !none.contains("--cpus"));
        let mut s = spec(vec![]);
        s.memory = "512M".into();
        s.cpus = "0.50".into();
        let script = start(&s).unwrap().script;
        assert!(script.contains("--memory '512m' --cpus '0.5' --label"));
        let run = script.find("docker run").unwrap();
        assert!(script.find("--memory").unwrap() > run);
        for (m, c) in [
            ("1g; id", ""),
            ("$(id)", ""),
            ("", "1;id"),
            ("", "-1"),
            ("5m", ""),
        ] {
            let mut s = spec(vec![]);
            s.memory = m.into();
            s.cpus = c.into();
            assert!(start(&s).is_err(), "{m:?} {c:?}");
        }
    }

    #[test]
    fn secrets_go_to_stdin_and_never_into_the_command() {
        let s = start(&spec(vec![
            ("DB_PASSWORD", "hunter2-hunter2"),
            ("TOKEN", "a'b\"c$(id)`x`"),
        ]))
        .unwrap();
        assert!(!s.script.contains("hunter2") && !s.script.contains("DB_PASSWORD"));
        assert!(!s.script.contains("$(id)") && !s.script.contains("TOKEN"));
        let stdin = String::from_utf8(s.stdin).unwrap();
        assert_eq!(stdin, "DB_PASSWORD=hunter2-hunter2\nTOKEN=a'b\"c$(id)`x`\n");
    }

    #[test]
    fn env_file_is_private_and_removed_even_when_the_run_fails() {
        let s = start(&spec(vec![])).unwrap();
        let umask = s.script.find("umask 077").unwrap();
        let write = s.script.find("cat > \"$f\"").unwrap();
        assert!(umask < write, "mode 600 must be set before the file exists");
        assert!(s.script.contains("rc=$?; rm -f \"$f\"; exit $rc"));
        assert!(s.script.contains("/dev/shm/"));
        assert!(!s.script.contains("-e "), "no -e flags: env never in argv");
        assert!(s.script.contains(&format!("'ghcr.io/a/b@{DIGEST}'")));
    }

    #[test]
    fn containers_join_the_shared_network() {
        let s = start(&spec(vec![])).unwrap();
        assert!(s.script.contains("docker network create qalaa"));
        assert!(s.script.contains("--network qalaa"));
        let net = s.script.find("docker network").unwrap();
        let run = s.script.find("docker run").unwrap();
        assert!(net < run);
    }

    #[test]
    fn file_paths_are_plain_relative_segments() {
        for ok in ["a", ".qalaa/proxy/routes.json", "a-b_c/d.e"] {
            assert!(
                read_file(ok).is_ok() && write_file(ok, b"x").is_ok(),
                "{ok}"
            );
        }
        for bad in [
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a//b",
            "a/",
            "./a",
            "a b",
            "a;b",
            "a$(id)",
            "a`id`",
            "a'b",
            "a\nb",
        ] {
            assert!(
                read_file(bad).is_err() && write_file(bad, b"x").is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn write_is_atomic_and_content_goes_to_stdin() {
        let w = write_file(".qalaa/proxy/routes.json", b"{\"version\":1}").unwrap();
        assert_eq!(w.stdin, b"{\"version\":1}");
        assert!(
            !w.script.contains("version"),
            "content never enters the command"
        );
        let umask = w.script.find("umask 077").unwrap();
        let tmp = w.script.find("cat > \"$p.tmp\"").unwrap();
        assert!(
            umask < tmp,
            "owner-only mode must be set before the file exists"
        );
        let mv = w.script.find("mv -f \"$p.tmp\" \"$p\"").unwrap();
        assert!(tmp < mv);
        assert!(
            w.script.contains("rm -f \"$p.tmp\""),
            "temp file cleaned on failure"
        );
    }

    #[test]
    fn read_uses_a_distinct_status_for_a_missing_file() {
        let r = read_file(".qalaa/proxy/routes.json").unwrap();
        assert!(r.contains(&format!("exit {EXIT_MISSING}")));
        assert_ne!(EXIT_MISSING, EXIT_GONE);
    }

    #[test]
    fn unsafe_env_entries_are_refused() {
        for (k, v) in [
            ("A B", "x"),
            ("A;B", "x"),
            ("1A", "x"),
            ("", "x"),
            ("A", "line1\nline2"),
            ("A", "nul\0"),
        ] {
            assert!(start(&spec(vec![(k, v)])).is_err(), "{k:?}={v:?}");
        }
    }

    #[test]
    fn start_refuses_a_tag_or_bad_name() {
        let mut s = spec(vec![]);
        s.image = "ghcr.io/a/b:latest".into();
        assert!(start(&s).is_err());
        let mut s = spec(vec![]);
        s.name = "x; id".into();
        assert!(start(&s).is_err());
    }
}
