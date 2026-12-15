//! Shell commands for app jobs, Docker cleanup and the security checks. Everything
//! dynamic is validated and single-quoted. The read-only scripts are constants; the only
//! commands that change a server are the three cleanup removals, which take explicit
//! image references or container ids chosen by `qalaa_core::cleanup`, never a filter,
//! and which cannot name a volume.

use std::time::Duration;

use qalaa_core::jobs::OUTPUT_KEEP;
use qalaa_core::runtime::RuntimeError;

use crate::SshDocker;
use crate::cmd::{quote, valid_container};

fn bad(what: &str) -> RuntimeError {
    RuntimeError::Command(format!("refused unsafe {what}"))
}

/// A job may run this long before the panel gives up on it.
pub const JOB_LIMIT: Duration = Duration::from_secs(3600);
const READ_LIMIT: Duration = Duration::from_secs(90);
const REMOVE_LIMIT: Duration = Duration::from_secs(15 * 60);
/// References per `docker rmi` call, so the command line stays short.
pub const REMOVE_CHUNK: usize = 100;

/// Runs `command` with `sh -c` inside `container`. The command is one quoted argument, so
/// nothing in it can end the word it is in or reach the host shell. Output is the last
/// 64 KiB of stdout and stderr together (bounded while it runs), and the exit status is
/// the command's own.
pub fn job_exec(container: &str, command: &str) -> Result<String, RuntimeError> {
    if !valid_container(container) {
        return Err(bad("container name"));
    }
    if !qalaa_core::jobs::valid_command(command) {
        return Err(bad("job command"));
    }
    // The output goes through `tail -c` while the command runs, so the host never holds
    // more than 64 KiB of it. The exit status travels in a file because a pipe hides it.
    Ok(format!(
        "d=$(mktemp -d) || exit 125; trap 'rm -rf \"$d\"' EXIT; \
         {{ docker exec {} sh -c {} 2>&1; echo $? >\"$d/rc\"; }} | tail -c {OUTPUT_KEEP} >\"$d/out\"; \
         rc=$(cat \"$d/rc\" 2>/dev/null) || rc=125; cat \"$d/out\"; exit \"${{rc:-125}}\"",
        quote(container),
        quote(command)
    ))
}

/// What a job run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobResult {
    pub exit_code: Option<u32>,
    pub output: String,
}

/// What one cleanup command printed and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepResult {
    pub exit_code: Option<u32>,
    pub output: String,
}

impl StepResult {
    pub fn ok(&self) -> bool {
        self.exit_code == Some(0)
    }
}

/// Read-only. Prints `@@df`, `@@disk`, `@@ctr`, `@@img`, `@@vol` sections, each failing
/// step leaving its section empty. Output is bounded.
pub const CLEANUP_INVENTORY: &str = "\
echo '@@df'; docker system df --format '{{.Type}}\t{{.TotalCount}}\t{{.Active}}\t{{.Size}}\t{{.Reclaimable}}' 2>/dev/null | head -n 20; \
echo '@@disk'; df -P -k / 2>/dev/null | tail -n 1; \
echo '@@ctr'; docker ps -aq --no-trunc 2>/dev/null | head -n 2000 | xargs -r docker inspect -f '{{.Id}}|{{.Name}}|{{.State.Status}}|{{.Image}}|{{index .Config.Labels \"qalaa.managed\"}}|{{.State.FinishedAt}}' 2>/dev/null; \
echo '@@img'; docker image ls --digests --no-trunc --format '{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.Digest}}\t{{.Size}}\t{{.CreatedAt}}' 2>/dev/null | head -n 5000; \
echo '@@vol'; docker volume ls -q -f dangling=true 2>/dev/null | head -n 500; \
echo '@@end'; exit 0";

/// Read-only. The same `docker system df` table, to measure what a cleanup freed.
pub const CLEANUP_DF: &str = "docker system df --format '{{.Type}}\t{{.TotalCount}}\t{{.Active}}\t{{.Size}}\t{{.Reclaimable}}'";

/// `docker rm` of exactly these containers (no `-f`, no `-v`: a running container is
/// refused by Docker, and its volumes are never touched).
pub fn remove_containers(ids: &[String]) -> Result<String, RuntimeError> {
    if ids.is_empty() {
        return Err(bad("empty list"));
    }
    let mut args = Vec::new();
    for id in ids {
        if id.len() != 64 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(bad("container id"));
        }
        args.push(quote(id));
    }
    Ok(format!("docker rm {} 2>&1", args.join(" ")))
}

/// An image id `docker rmi` may be given. Tags and digests are refused on purpose: a tag
/// can move to another image after the plan was made, an id cannot.
fn image_id(r: &str) -> Result<String, RuntimeError> {
    let ok = r.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if ok {
        Ok(quote(r))
    } else {
        Err(bad("image id"))
    }
}

/// `docker rmi` of exactly these image ids (no `-f`: an image a container uses is
/// refused by Docker).
pub fn remove_images(ids: &[String]) -> Result<String, RuntimeError> {
    if ids.is_empty() {
        return Err(bad("empty list"));
    }
    let args: Result<Vec<String>, _> = ids.iter().map(|r| image_id(r)).collect();
    Ok(format!("docker rmi {} 2>&1", args?.join(" ")))
}

/// Build cache older than a day. Cache a build is using is never pruned by Docker.
pub const PRUNE_CACHE: &str = "docker builder prune -f --filter until=24h 2>&1";

/// Every read-only security check, each as `@@name`, the command's output, `@@rc n`. An
/// output cut at 2000 lines gets `@@rc 999`, which the judge reads as "unknown".
/// Nothing here writes. A command that needs root and cannot get it prints its error,
/// which the parser reads as "unknown", never as "pass". `MATCH_PRESENT` also stands for
/// "a Match block cannot be ruled out": an unreadable config file, or an `Include` of
/// anything but a plain file name in `sshd_config.d`, which the scan does not follow.
/// `grep -R` follows symlinks, so a linked file in `sshd_config.d` is read too.
pub const SECURITY_SCRIPT: &str = "\
chk() { n=$1; shift; o=$(\"$@\" 2>&1); rc=$?; echo \"@@$n\"; printf '%s\\n' \"$o\" | head -n 2000; c=$(printf '%s\\n' \"$o\" | wc -l); [ \"$c\" -gt 2000 ] && rc=999; echo \"@@rc $rc\"; }; \
chk updates sh -c 'command -v apt-get >/dev/null 2>&1 || exit 127; apt-get -s -o Debug::NoLocking=1 upgrade'; \
chk reboot sh -c 'command -v apt-get >/dev/null 2>&1 || exit 127; if [ -f /var/run/reboot-required ]; then echo required; cat /var/run/reboot-required.pkgs 2>/dev/null; else echo none; fi; if command -v needrestart >/dev/null 2>&1; then needrestart -b -r l 2>/dev/null | grep NEEDRESTART-KSTA; fi; exit 0'; \
chk firewall sh -c 'ufw status 2>&1 | head -n 40; for s in ufw firewalld nftables; do echo \"SYS $s=$(systemctl is-active $s 2>&1 | head -n 1)\"; done; exit 0'; \
chk ports ss -ltnH; \
chk sshd sh -c 'PATH=$PATH:/usr/sbin:/sbin; { sshd -T 2>/dev/null || sudo -n sshd -T 2>/dev/null; } || exit 1; f=$(ls -d /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null); [ -n \"$f\" ] || f=/etc/ssh/sshd_config; grep -RqiE \"^[[:space:]]*match([[:space:]]|=)\" $f 2>/dev/null; r=$?; i=$(grep -RhiE \"^[[:space:]]*include([[:space:]]|=)\" $f 2>/dev/null | grep -viE \"^[[:space:]]*include([[:space:]]+|[[:space:]]*=[[:space:]]*)(/etc/ssh/)?sshd_config\\.d/[^[:space:]/]*$\"); if [ $r -ne 1 ] || [ -n \"$i\" ]; then echo MATCH_PRESENT; fi'; \
chk docker docker version --format '{{.Server.Version}}'; \
exit 0";

impl SshDocker {
    /// Runs a job command in the app's container. A non-zero exit status is a result, not
    /// an error; an error means the command could not be run at all.
    pub async fn run_job(&self, container: &str, command: &str) -> Result<JobResult, RuntimeError> {
        let script = job_exec(container, command)?;
        let out = self.exec(&script, None, JOB_LIMIT).await?;
        Ok(JobResult {
            exit_code: out.code,
            output: out.stdout,
        })
    }

    /// The read-only inventory of Docker's disk use.
    pub async fn cleanup_inventory(&self) -> Result<String, RuntimeError> {
        self.run_with(CLEANUP_INVENTORY, None, READ_LIMIT).await
    }

    pub async fn cleanup_df(&self) -> Result<String, RuntimeError> {
        self.run_with(CLEANUP_DF, None, READ_LIMIT).await
    }

    async fn cleanup_step(&self, script: &str) -> Result<StepResult, RuntimeError> {
        let out = self.exec(script, None, REMOVE_LIMIT).await?;
        Ok(StepResult {
            exit_code: out.code,
            output: out.stdout,
        })
    }

    /// A non-zero exit status is a result, not an error: the caller records it.
    pub async fn cleanup_remove_containers(
        &self,
        ids: &[String],
    ) -> Result<StepResult, RuntimeError> {
        self.cleanup_step(&remove_containers(ids)?).await
    }

    pub async fn cleanup_remove_images(&self, ids: &[String]) -> Result<StepResult, RuntimeError> {
        self.cleanup_step(&remove_images(ids)?).await
    }

    pub async fn cleanup_prune_cache(&self) -> Result<StepResult, RuntimeError> {
        self.cleanup_step(PRUNE_CACHE).await
    }

    /// The text the judge in `qalaa_core::secchecks` reads.
    pub async fn security_output(&self) -> Result<String, RuntimeError> {
        self.run_with(SECURITY_SCRIPT, None, READ_LIMIT).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[test]
    fn a_job_command_is_one_quoted_argument_to_sh_c() {
        let s = job_exec("web-1", "echo 'hi'; rm -rf /tmp/x").unwrap();
        assert!(s.contains("docker exec 'web-1' sh -c 'echo '\\''hi'\\''; rm -rf /tmp/x'"));
        // Bounded while running: the output is piped through tail, never a growing file.
        assert!(s.contains("| tail -c 65536 >\"$d/out\""));
        assert!(!s.contains("mktemp)") && s.contains("mktemp -d"));
        assert!(s.contains("trap 'rm -rf"));
    }

    #[test]
    fn a_hostile_container_or_command_is_refused() {
        for c in ["a b", "x;id", "$(id)", "", "-rm"] {
            assert!(job_exec(c, "ls").is_err(), "{c:?}");
        }
        assert!(job_exec("web", "").is_err());
        assert!(job_exec("web", "a\0b").is_err());
        assert!(job_exec("web", &"x".repeat(5000)).is_err());
    }

    #[test]
    fn dollar_and_backticks_stay_inside_the_quotes() {
        let s = job_exec("web", "echo $HOME `id` $(whoami)").unwrap();
        assert!(s.contains("sh -c 'echo $HOME `id` $(whoami)'"));
    }

    #[test]
    fn the_removals_name_each_target_and_never_force_or_touch_volumes() {
        let s = remove_containers(&[hex('a'), hex('b')]).unwrap();
        assert_eq!(s, format!("docker rm '{}' '{}' 2>&1", hex('a'), hex('b')));
        assert!(!s.contains(" -f") && !s.contains(" -v") && !s.contains("volume"));
        let refs = [
            format!("sha256:{}", hex('c')),
            format!("sha256:{}", hex('d')),
        ];
        let s = remove_images(&refs).unwrap();
        assert!(s.starts_with("docker rmi '") && s.ends_with(" 2>&1") && !s.contains("exit 0"));
        assert!(!s.contains(" -f") && !s.contains("prune") && !s.contains("volume"));
        assert_eq!(s.matches('\'').count(), 2 * refs.len());
    }

    #[test]
    fn hostile_targets_are_refused() {
        let long_bad = format!("{};id", "a".repeat(60));
        let upper = "G".repeat(64);
        for id in ["", "abc", upper.as_str(), long_bad.as_str()] {
            assert!(remove_containers(&[id.to_owned()]).is_err(), "{id:?}");
        }
        for r in [
            "",
            "nginx",
            "nginx:",
            "a b:1",
            "x;id:1",
            "$(id)",
            // Tags and digests are refused: only the id the plan inspected may be removed.
            "nginx:1.27",
            "ghcr.io/acme/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "registry.example:5000/web:ci-1",
            "nginx:1;id",
            "sha256:zz",
            "repo@sha256:short",
            "UPPER:1",
            "-f",
            "--all",
        ] {
            assert!(remove_images(&[r.to_owned()]).is_err(), "{r:?}");
        }
        assert!(remove_containers(&[]).is_err());
        assert!(remove_images(&[]).is_err());
    }

    #[test]
    fn the_read_only_scripts_hold_no_changing_command() {
        for s in [CLEANUP_INVENTORY, SECURITY_SCRIPT, CLEANUP_DF] {
            for forbidden in [
                "rm ",
                "rmi",
                "prune",
                "kill",
                "docker stop",
                "systemctl restart",
                "install",
                "upgrade -y",
                "ufw enable",
                "systemctl start",
                "--force",
            ] {
                assert!(
                    !s.contains(forbidden),
                    "{forbidden:?} in a read-only script"
                );
            }
        }
        // The one `apt-get` call is the simulation.
        assert!(SECURITY_SCRIPT.contains("apt-get -s "));
        assert!(PRUNE_CACHE.contains("until=24h"));
        assert!(
            !PRUNE_CACHE.contains("volume")
                && !PRUNE_CACHE.contains("--all")
                && !PRUNE_CACHE.contains(" -a")
        );
    }

    #[test]
    fn the_security_script_has_a_section_per_check_and_always_exits_zero() {
        for n in ["updates", "reboot", "firewall", "ports", "sshd", "docker"] {
            assert!(SECURITY_SCRIPT.contains(&format!("chk {n} ")), "{n}");
        }
        assert!(SECURITY_SCRIPT.ends_with("exit 0"));
        // A cut output must not look complete, and there is no file-reading fallback.
        assert!(SECURITY_SCRIPT.contains("rc=999") && !SECURITY_SCRIPT.contains("FILES"));
        assert!(!SECURITY_SCRIPT.contains("sshd_config.d/*.conf"));
        assert!(CLEANUP_INVENTORY.ends_with("exit 0"));
    }
}
