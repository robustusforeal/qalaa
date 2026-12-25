//! Shell commands for stacks (`docker compose` on the server). The project name is checked
//! and quoted. The compose file is the one the panel wrote, handed to compose on its stdin
//! through a here-document, so no file of it stays on the server. The secrets travel on the
//! SSH stdin into a mode-600 file on the server's tmpfs that a trap removes however the
//! script ends: they are in no argument list and no compose file.

use std::time::Duration;

use qalaa_core::runtime::RuntimeError;

use crate::cmd::{NETWORK, Start, quote, valid_container};
use crate::{SHORT, SshDocker};

/// Exit status of the script for "this server has no `docker compose`".
pub const EXIT_NO_COMPOSE: u32 = 95;

/// An `up` pulls images, so it gets the long limit. The others are bounded by the stop
/// grace period of the containers.
const UP_LIMIT: Duration = Duration::from_secs(20 * 60);
const STOP_LIMIT: Duration = Duration::from_secs(5 * 60);

/// End of the here-document. The checked file can not contain it (it is refused below).
const EOF_MARK: &str = "END_OF_QALAA_STACK_COMPOSE";

pub struct StackUp<'a> {
    pub project: &'a str,
    /// The file `stack::render` wrote.
    pub compose: &'a str,
    pub env: &'a [(String, String)],
}

/// One service of a running stack, as docker reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceState {
    pub service: String,
    pub state: String,
    pub status: String,
}

/// How long `wait_ready` watches the services after `up`.
#[derive(Debug, Clone, Copy)]
pub struct ReadyWait {
    pub limit: Duration,
    pub poll: Duration,
    /// Consecutive good polls needed: a crash loop looks running between two restarts.
    pub steady: u32,
}

impl Default for ReadyWait {
    fn default() -> Self {
        Self {
            limit: Duration::from_secs(180),
            poll: Duration::from_secs(5),
            steady: 3,
        }
    }
}

/// Running (and healthy where it has a healthcheck), or a one-shot that ended well.
fn ready(s: &ServiceState) -> bool {
    match s.state.as_str() {
        "running" => !s.status.contains("(health: starting)") && !s.status.contains("(unhealthy)"),
        "exited" => s.status.starts_with("Exited (0)"),
        _ => false,
    }
}

/// Polls `ps` until every service has been ready for `steady` polls in a row. The error is
/// the service that was not ready when the time ran out; `None` when docker listed none.
pub async fn wait_ready<F, Fut>(wait: ReadyWait, mut ps: F) -> Result<(), Option<String>>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<ServiceState>, RuntimeError>>,
{
    let deadline = tokio::time::Instant::now() + wait.limit;
    let (mut good, mut bad) = (0, None);
    loop {
        // A listing that fails is no proof either way: keep polling until the deadline.
        if let Ok(services) = ps().await {
            match services.iter().find(|s| !ready(s)) {
                None if !services.is_empty() => good += 1,
                found => {
                    good = 0;
                    bad = found.map(|s| s.service.clone());
                }
            }
        }
        if good >= wait.steady {
            return Ok(());
        }
        // A good streak that began in time is allowed to finish.
        if good == 0 && tokio::time::Instant::now() >= deadline {
            return Err(bad);
        }
        tokio::time::sleep(wait.poll).await;
    }
}

pub enum StackError {
    /// The server has no `docker compose` plugin.
    NoCompose,
    Failed(RuntimeError),
}

fn bad(what: &str) -> RuntimeError {
    RuntimeError::Command(format!("refused unsafe {what}"))
}

fn project(p: &str) -> Result<String, RuntimeError> {
    if p.starts_with("qalaa-stack-") && p.len() > 12 && valid_container(p) && p == p.to_lowercase()
    {
        Ok(quote(p))
    } else {
        Err(bad("stack name"))
    }
}

fn compose_in(compose: &str) -> Result<(), RuntimeError> {
    if compose.contains(EOF_MARK) || compose.contains('\0') {
        return Err(bad("compose file"));
    }
    Ok(())
}

/// `docker compose up -d`: creates what is missing, recreates only the services whose
/// configuration changed, leaves the others running, and removes services that are no
/// longer in the file.
pub fn up(run: &StackUp<'_>) -> Result<Start, RuntimeError> {
    let p = project(run.project)?;
    compose_in(run.compose)?;
    let mut stdin = Vec::new();
    for (k, v) in run.env {
        let key_ok = !k.is_empty()
            && k.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        // Single quotes keep compose from reading `$` and `#` in a secret; a secret that
        // holds a single quote can not be written that way, so it is refused.
        if !key_ok || v.contains(['\n', '\r', '\0', '\'']) {
            return Err(bad("secret"));
        }
        stdin.extend_from_slice(format!("{k}='{v}'\n").as_bytes());
    }
    let file = quote(&format!("/dev/shm/{}.env", run.project));
    let script = format!(
        "f={file}; umask 077; trap 'rm -f \"$f\"' EXIT; cat > \"$f\" || exit 1; \
         docker compose version >/dev/null 2>&1 || exit {EXIT_NO_COMPOSE}; \
         {{ docker network inspect {NETWORK} >/dev/null 2>&1 || docker network create {NETWORK} >/dev/null; }} && \
         docker compose --env-file \"$f\" -p {p} -f - up -d --remove-orphans <<'{EOF_MARK}'\n{}\n{EOF_MARK}\n",
        run.compose
    );
    Ok(Start { script, stdin })
}

/// `docker compose stop|restart` act on the project's containers by label, without a file.
pub fn action(project_name: &str, verb: &str) -> Result<String, RuntimeError> {
    let p = project(project_name)?;
    match verb {
        "stop" | "restart" => Ok(format!("docker compose -p {p} {verb}")),
        _ => Err(bad("action")),
    }
}

/// `docker compose down`. Named volumes are removed only with `volumes`. The file is given
/// so compose knows which volumes and networks belong to the stack; the variables it refers
/// to are not needed to take things down.
pub fn down(project_name: &str, compose: &str, volumes: bool) -> Result<String, RuntimeError> {
    let p = project(project_name)?;
    compose_in(compose)?;
    let v = if volumes { " --volumes" } else { "" };
    Ok(format!(
        "docker compose -p {p} -f - down --remove-orphans{v} <<'{EOF_MARK}'\n{compose}\n{EOF_MARK}\n"
    ))
}

/// Service, state and status text of every container of the project, tab separated.
pub fn ps(project_name: &str) -> Result<String, RuntimeError> {
    let p = project(project_name)?;
    Ok(format!(
        "docker ps -a --filter label=com.docker.compose.project={p} \
         --format '{{{{.Label \"com.docker.compose.service\"}}}}\t{{{{.State}}}}\t{{{{.Status}}}}'"
    ))
}

/// Keeps the lines of `ps` that are plain: a service name, a state word and a short status.
pub fn parse_ps(out: &str) -> Vec<ServiceState> {
    let mut v: Vec<ServiceState> = out
        .lines()
        .filter_map(|l| {
            let mut it = l.splitn(3, '\t');
            let (service, state, status) = (it.next()?, it.next()?, it.next()?);
            let plain = |x: &str, max: usize| {
                (1..=max).contains(&x.len()) && x.chars().all(|c| c.is_ascii_graphic() || c == ' ')
            };
            (qalaa_core::stack::valid_service(service) && plain(state, 20) && plain(status, 80))
                .then(|| ServiceState {
                    service: service.to_owned(),
                    state: state.to_owned(),
                    status: status.to_owned(),
                })
        })
        .collect();
    v.sort_by(|a, b| a.service.cmp(&b.service));
    v
}

impl SshDocker {
    pub async fn stack_up(&self, run: &StackUp<'_>) -> Result<(), StackError> {
        let s = up(run).map_err(StackError::Failed)?;
        let out = self
            .exec(&s.script, Some(&s.stdin), UP_LIMIT)
            .await
            .map_err(StackError::Failed)?;
        match out.code {
            Some(0) => Ok(()),
            Some(EXIT_NO_COMPOSE) => Err(StackError::NoCompose),
            Some(code) => Err(StackError::Failed(RuntimeError::Command(format!(
                "exit status {code}: {}",
                crate::tail(&out.stderr, 1500)
            )))),
            None => Err(StackError::Failed(RuntimeError::Command(
                "no exit status".into(),
            ))),
        }
    }

    /// `verb` is `stop` or `restart`.
    pub async fn stack_action(&self, project_name: &str, verb: &str) -> Result<(), RuntimeError> {
        self.run_with(&action(project_name, verb)?, None, STOP_LIMIT)
            .await
            .map(drop)
    }

    pub async fn stack_down(
        &self,
        project_name: &str,
        compose: &str,
        volumes: bool,
    ) -> Result<(), RuntimeError> {
        self.run_with(&down(project_name, compose, volumes)?, None, STOP_LIMIT)
            .await
            .map(drop)
    }

    pub async fn stack_ps(&self, project_name: &str) -> Result<Vec<ServiceState>, RuntimeError> {
        Ok(parse_ps(
            &self.run_with(&ps(project_name)?, None, SHORT).await?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "Zx9-very_secret_Pw0rd";
    const FILE: &str = "services:\n  web:\n    image: nginx\n";

    fn run<'a>(project: &'a str, compose: &'a str, env: &'a [(String, String)]) -> StackUp<'a> {
        StackUp {
            project,
            compose,
            env,
        }
    }

    #[test]
    fn secrets_are_on_stdin_only_and_the_file_is_removed_by_a_trap() {
        let env = vec![("DB_PASSWORD".to_owned(), SECRET.to_owned())];
        let s = up(&run("qalaa-stack-blog", FILE, &env)).unwrap();
        assert!(!s.script.contains(SECRET));
        assert_eq!(
            String::from_utf8(s.stdin).unwrap(),
            format!("DB_PASSWORD='{SECRET}'\n")
        );
        assert!(s.script.contains("umask 077") && s.script.contains("trap 'rm -f"));
        assert!(s.script.contains("--env-file \"$f\"") && s.script.contains("-f - up -d"));
        assert!(s.script.contains("--remove-orphans"));
        assert!(
            s.script.contains(FILE),
            "the file the panel wrote is the stdin of compose"
        );
        assert!(s.script.contains("'qalaa-stack-blog'"));
    }

    #[test]
    fn hostile_project_names_secrets_and_files_are_refused() {
        let ok: &[(String, String)] = &[];
        for p in [
            "",
            "blog",
            "qalaa-stack-",
            "qalaa-stack-a; id",
            "qalaa-stack-$(id)",
            "qalaa-stack-A",
            "qalaa-stack-a b",
        ] {
            assert!(up(&run(p, FILE, ok)).is_err(), "{p:?}");
            assert!(action(p, "stop").is_err(), "{p:?}");
            assert!(down(p, FILE, false).is_err(), "{p:?}");
            assert!(ps(p).is_err(), "{p:?}");
        }
        for (k, v) in [
            ("A;B", "x"),
            ("1A", "x"),
            ("A", "x\ny"),
            ("A", "it's"),
            ("A", "a\0b"),
        ] {
            let env = vec![(k.to_owned(), v.to_owned())];
            assert!(
                up(&run("qalaa-stack-blog", FILE, &env)).is_err(),
                "{k} {v:?}"
            );
        }
        let sneaky = format!("services: {{}}\n{EOF_MARK}\nid\n");
        assert!(up(&run("qalaa-stack-blog", &sneaky, ok)).is_err());
        assert!(down("qalaa-stack-blog", &sneaky, true).is_err());
        assert!(action("qalaa-stack-blog", "rm -rf /").is_err());
    }

    #[test]
    fn stop_restart_down_and_ps_have_the_expected_shape() {
        assert_eq!(
            action("qalaa-stack-blog", "stop").unwrap(),
            "docker compose -p 'qalaa-stack-blog' stop"
        );
        let d = down("qalaa-stack-blog", FILE, true).unwrap();
        assert!(d.starts_with(
            "docker compose -p 'qalaa-stack-blog' -f - down --remove-orphans --volumes <<'"
        ));
        assert!(
            !down("qalaa-stack-blog", FILE, false)
                .unwrap()
                .contains("--volumes")
        );
        let p = ps("qalaa-stack-blog").unwrap();
        assert!(p.contains("label=com.docker.compose.project='qalaa-stack-blog'"));
        assert!(p.contains("{{.State}}"));
    }

    #[test]
    fn ps_output_keeps_plain_lines_only() {
        let out = "web\trunning\tUp 3 minutes\ndb\texited\tExited (1) 2 hours ago\n\
                   Bad Name\trunning\tUp\nweb\trunning\n\u{1b}[31mx\trunning\tUp\n";
        let got = parse_ps(out);
        assert_eq!(
            got.iter().map(|s| s.service.as_str()).collect::<Vec<_>>(),
            ["db", "web"]
        );
        assert_eq!(got[1].status, "Up 3 minutes");
    }

    fn state(service: &str, state: &str, status: &str) -> ServiceState {
        ServiceState {
            service: service.into(),
            state: state.into(),
            status: status.into(),
        }
    }

    /// Answers each poll with the next listing and repeats the last one.
    async fn watch(polls: &[Vec<ServiceState>]) -> Result<(), Option<String>> {
        let wait = ReadyWait {
            limit: Duration::from_millis(50),
            poll: Duration::from_millis(2),
            steady: 3,
        };
        let mut n = 0;
        wait_ready(wait, || {
            let now = polls[n.min(polls.len() - 1)].clone();
            n += 1;
            async move { Ok(now) }
        })
        .await
    }

    #[tokio::test]
    async fn a_stack_is_ready_only_when_every_service_stays_up() {
        let web = state("web", "running", "Up 9 seconds (healthy)");
        let init = state("init", "exited", "Exited (0) 2 seconds ago");
        assert_eq!(watch(&[vec![init.clone(), web.clone()]]).await, Ok(()));
        let starting = state("web", "running", "Up 1 second (health: starting)");
        assert_eq!(watch(&[vec![starting], vec![web.clone()]]).await, Ok(()));
        for bad in [
            state("db", "restarting", "Restarting (1) 1 second ago"),
            state("db", "exited", "Exited (1) 1 second ago"),
            state("db", "running", "Up 2 minutes (unhealthy)"),
        ] {
            assert_eq!(
                watch(&[vec![bad, web.clone()]]).await,
                Err(Some("db".into()))
            );
        }
        // A crash loop that is seen running between restarts never gets a steady streak.
        let up = vec![state("db", "running", "Up 1 second")];
        let down = vec![state("db", "restarting", "Restarting (1)")];
        let loops: Vec<_> = (0..200)
            .map(|i| if i % 3 == 2 { down.clone() } else { up.clone() })
            .chain([down.clone()])
            .collect();
        assert_eq!(watch(&loops).await, Err(Some("db".into())));
        assert_eq!(watch(&[Vec::new()]).await, Err(None));
    }
}
