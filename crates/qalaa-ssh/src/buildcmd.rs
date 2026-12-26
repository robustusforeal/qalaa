//! Builds the shell scripts a build runs on the builder server. Every dynamic part is a
//! validated type or is re-checked here, and is single-quoted. Secrets (the deploy key,
//! the registry login) travel on stdin and are never in a script, so they are in neither
//! argv nor the process list. Temporary files live on the server's tmpfs, are created
//! with mode 600 and are removed by a trap even when the script fails.

use qalaa_core::build::flow::{BuildPlan, RegistryLogin};
use qalaa_core::build::source::{MARK_DOCKERFILE, PROBE_FILES, READ_FILES};
use qalaa_core::build::{
    fetch_refspec, parse_db_image, parse_registry_host, parse_repo_path,
    validate_registry_password, validate_registry_user,
};
use qalaa_core::deploy::Digest;

use crate::cmd::{Start, quote};

/// Exit status a script uses for "the time limit ran out".
pub const EXIT_TIMEOUT: u32 = 97;

fn unsafe_value(what: &str) -> String {
    format!("refused unsafe {what}")
}

/// Temporary directory, removed on exit. `extra` is added to the exit trap.
fn tmp_prelude(plan: &BuildPlan, extra: &str) -> String {
    format!(
        "set -e; umask 077; t=/dev/shm/qalaa-build-{id}; rm -rf \"$t\"; mkdir -p \"$t\"; \
         trap '{extra}rm -rf \"$t\"' EXIT\n",
        id = plan.short_id()
    )
}

/// A private Docker config directory (so a login never touches the real one), plus the
/// login itself when the app's registry needs one. The login is read from stdin: one line
/// for the user, one for the password.
fn docker_prelude(plan: &BuildPlan, extra: &str) -> Result<(String, Vec<u8>), String> {
    let mut s = tmp_prelude(plan, extra);
    s.push_str(
        "export DOCKER_CONFIG=\"$t/docker\"; mkdir -p \"$DOCKER_CONFIG\"; \
         if [ -d \"$HOME/.docker/cli-plugins\" ]; then \
         ln -s \"$HOME/.docker/cli-plugins\" \"$DOCKER_CONFIG/cli-plugins\"; fi\n",
    );
    let mut stdin = Vec::new();
    if let Some(RegistryLogin {
        host,
        username,
        password,
    }) = &plan.registry
    {
        let host = parse_registry_host(host).map_err(|_| unsafe_value("registry host"))?;
        validate_registry_user(username).map_err(|_| unsafe_value("registry user"))?;
        validate_registry_password(password.expose())
            .map_err(|_| unsafe_value("registry password"))?;
        s.push_str(&format!(
            "IFS= read -r qu; IFS= read -r qp; \
             printf '%s' \"$qp\" | docker login -u \"$qu\" --password-stdin {} >/dev/null\n",
            quote(&host)
        ));
        stdin.extend_from_slice(format!("{username}\n{}\n", password.expose()).as_bytes());
    }
    Ok((s, stdin))
}

fn src_dir(plan: &BuildPlan) -> String {
    format!("\"$HOME/.qalaa/src/\"{}", quote(plan.app.as_str()))
}

/// The temporary directory and the git environment: no prompts, the deploy key if there is
/// one (read from stdin), and host keys that are checked, never trusted on first use.
fn git_env(plan: &BuildPlan) -> (String, Vec<u8>) {
    let mut s = tmp_prelude(plan, "");
    s.push_str("export GIT_TERMINAL_PROMPT=0\n");
    let mut stdin = Vec::new();
    if let Some(key) = &plan.deploy_key {
        s.push_str(
            "cat > \"$t/key\"; chmod 600 \"$t/key\"; \
             export GIT_SSH_COMMAND=\"ssh -i $t/key -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o BatchMode=yes\"\n",
        );
        stdin.extend_from_slice(key.expose().as_bytes());
    } else {
        s.push_str(
            "export GIT_SSH_COMMAND=\"ssh -o StrictHostKeyChecking=yes -o BatchMode=yes\"\n",
        );
    }
    (s, stdin)
}

/// Clones or fetches the repository and checks out exactly the commit. A private
/// repository needs `ssh` and a deploy key; the git host's key must already be in the
/// builder's `known_hosts` (host keys are checked, never trusted on first use).
pub fn fetch(plan: &BuildPlan) -> Result<Start, String> {
    let branch = quote(plan.branch.as_str());
    let refspec = quote(&fetch_refspec(&plan.branch));
    let sha = quote(plan.sha.as_str());
    let (mut s, stdin) = git_env(plan);
    // With submodules off, a folder reused from a build that had them on must not keep
    // their files: they are emptied (while the old commit still lists them) and their
    // cached clones removed. Both are allowed to find nothing.
    let reset_submodules = if plan.fetch_submodules {
        ""
    } else {
        "git submodule deinit --all --force >/dev/null 2>&1 || true\n\
         rm -rf .git/modules\n"
    };
    s.push_str(&format!(
        "d={dir}; mkdir -p \"$d\"; cd \"$d\"; [ -d .git ] || git init -q\n\
         {reset_submodules}\
         git remote remove origin >/dev/null 2>&1 || true\n\
         git remote add origin {url}\n\
         git fetch -q --no-tags --no-recurse-submodules --force origin {refspec}\n\
         git -c advice.detachedHead=false checkout -q -f --detach --no-recurse-submodules {sha}\n\
         git clean -ffdxq\n\
         [ \"$(git rev-parse HEAD)\" = {sha} ]\n",
        dir = src_dir(plan),
        url = quote(plan.repo_url.as_str()),
    ));
    if plan.fetch_submodules {
        s.push_str(&submodule_step(Some(sha.as_str())));
    }
    s.push_str(&format!("echo \"checked out \"{sha}\" of \"{branch}\n"));
    Ok(Start { script: s, stdin })
}

/// Exit status when a submodule address is not an allowed shape.
pub const EXIT_SUBMODULE_URL: u32 = 15;

/// One line of `git config --get-regexp`, `submodule.<name>.url <address>`, in the shapes
/// the repository rules accept: `https://host[:port]/path`, `ssh://user@host[:port]/path`
/// and `user@host:path`. No credentials, no spaces, no other transport.
const SUBMODULE_LINE_RE: &str = concat!(
    r"^submodule\.[A-Za-z0-9._/-]+\.url (",
    r"https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?/[A-Za-z0-9._/~+-]+",
    r"|ssh://[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?/[A-Za-z0-9._/~+-]+",
    r"|[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*:[A-Za-z0-9._~+][A-Za-z0-9._/~+-]*",
    r")$"
);

/// Updates the submodules of the checked-out commit with the same deploy key (the
/// `GIT_SSH_COMMAND` already exported), one level deep. Every address in `.gitmodules` must
/// pass `SUBMODULE_LINE_RE` and hold no `..` before anything is fetched; only the https and
/// ssh transports are allowed at all, so `file:` and `ext::` cannot run. The outer commit is
/// checked again afterwards (when its id is known: a shallow clone of a branch has none).
fn submodule_step(sha: Option<&str>) -> String {
    let verify = sha.map_or_else(String::new, |sha| {
        format!("[ \"$(git rev-parse HEAD)\" = {sha} ]\n")
    });
    format!(
        "if [ -f .gitmodules ]; then\n\
         git config -f .gitmodules --get-regexp '^submodule\\..*\\.url$' | while IFS= read -r l; do \
         case \"$l\" in *..*) echo 'refused a submodule address' >&2; exit {EXIT_SUBMODULE_URL};; esac; \
         printf '%s\\n' \"$l\" | grep -Eq {re} \
         || {{ echo 'refused a submodule address' >&2; exit {EXIT_SUBMODULE_URL}; }}; done\n\
         export GIT_ALLOW_PROTOCOL=https:ssh\n\
         git submodule sync -q\n\
         git submodule update -q --init --force\n\
         {verify}\
         fi\n",
        re = quote(SUBMODULE_LINE_RE),
    )
}

/// Looks at the source of a build without a Dockerfile. Prints `MARK_DOCKERFILE` when the
/// repository has the Dockerfile the build would use. Otherwise it prints `P <path>` for each
/// file (two levels deep, at most 500) and `F <name>:<line>` for each line of the small
/// files `READ_FILES` that are regular files (never links, at most 64 KiB each), all from the
/// build folder. The output is only parsed by the panel, never run.
fn inspect_body(plan: &BuildPlan, dir: &str) -> Result<String, String> {
    let (ctx, file) = build_paths(plan)?;
    // Docker's default lookup also takes a lowercase `dockerfile`; a configured path is exact.
    let dockerfiles = if !file.is_empty() {
        vec![file.clone()]
    } else if ctx.is_empty() {
        vec!["Dockerfile".to_owned(), "dockerfile".to_owned()]
    } else {
        vec![format!("{ctx}/Dockerfile"), format!("{ctx}/dockerfile")]
    };
    let found: Vec<String> = dockerfiles
        .iter()
        .map(|f| format!("[ -f {} ]", quote(f)))
        .collect();
    let mut s = format!("cd {dir}\n");
    // A configured Dockerfile that does not exist is not an error here: detection follows.
    s.push_str(&stay_inside(&[ctx.as_str()], &[file.as_str()]));
    s.push_str(&format!(
        "if {}; then echo {MARK_DOCKERFILE}; exit 0; fi\n",
        found.join(" || ")
    ));
    if !ctx.is_empty() {
        s.push_str(&format!("cd {}\n", quote(&ctx)));
    }
    s.push_str(
        "find . -maxdepth 2 -type f -not -path './.git/*' -not -path '*/node_modules/*' \
         | head -n 500 | sed 's|^\\./||; s/^/P /'\n",
    );
    // The listing is capped, so the files detection depends on are tested one by one.
    s.push_str(&format!(
        "for f in {}; do if [ -f \"$f\" ]; then echo \"P $f\"; fi; done\n",
        PROBE_FILES.join(" ")
    ));
    s.push_str(&format!("for f in {}; do ", READ_FILES.join(" ")));
    s.push_str(
        "if [ -f \"$f\" ] && [ ! -L \"$f\" ]; then \
         if [ -s \"$f\" ]; then head -c 65536 \"$f\" | sed \"s/^/F $f:/\"; else echo \"F $f:\"; fi; echo; fi; done\n",
    );
    Ok(s)
}

/// The inspect step of a build, run on the checked-out commit.
pub fn inspect(plan: &BuildPlan) -> Result<Start, String> {
    let mut s = tmp_prelude(plan, "");
    s.push_str(&inspect_body(plan, &src_dir(plan))?);
    Ok(Start {
        script: s,
        stdin: Vec::new(),
    })
}

/// The same look, for the "detect now" button: a shallow clone of the branch into the
/// temporary directory, so no commit id is needed and no source folder is touched.
pub fn detect(plan: &BuildPlan) -> Result<Start, String> {
    let (mut s, stdin) = git_env(plan);
    s.push_str(&format!(
        "git clone -q --depth 1 --no-tags --no-recurse-submodules --branch {} -- {} \"$t/src\"\n",
        quote(plan.branch.as_str()),
        quote(plan.repo_url.as_str()),
    ));
    if plan.fetch_submodules {
        s.push_str("cd \"$t/src\"\n");
        s.push_str(&submodule_step(None));
    }
    // Read by `build_source::inspected_commit`.
    s.push_str("echo \"C $(git -C \"$t/src\" rev-parse HEAD)\"\n");
    s.push_str(&inspect_body(plan, "\"$t/src\"")?);
    Ok(Start { script: s, stdin })
}

/// Build and push together must end on the builder within this, before the SSH limit:
/// giving up on the client side alone would leave `docker build` running there.
pub(crate) const REMOTE_BUILD_SECS: u64 = 43 * 60;

/// Builds the image from the repository root, tags it `repo:sha`, pushes it. The last
/// lines of the push output hold the digest.
pub fn build_push(plan: &BuildPlan) -> Result<Start, String> {
    let (mut s, stdin) = docker_prelude(plan, "")?;
    let tag = quote(&plan.sha_tag());
    let (ctx, file) = build_paths(plan)?;
    // A Dockerfile the panel generated (no Dockerfile in the repository) is written next to
    // the other temporary files, outside the build context, and used with `-f`.
    let generated = plan.source.dockerfile.is_some();
    // The repository's Dockerfile is not used then, so it need not exist.
    let (must, may) = if generated {
        ([ctx.as_str(), ""], [file.as_str()])
    } else {
        ([ctx.as_str(), file.as_str()], [""])
    };
    if let Some(text) = &plan.source.dockerfile {
        s.push_str(&format!(
            "printf '%s' {} > \"$t/Dockerfile.qalaa\"\n",
            quote(text)
        ));
    }
    s.push_str(&format!(
        "cd {dir}\n{inside}\
         end=$(($(date +%s) + {REMOTE_BUILD_SECS}))\n\
         bounded() {{ l=$((end - $(date +%s))); [ \"$l\" -gt 0 ] || l=1; timeout -k 30 \"$l\" \"$@\"; }}\n\
         failed() {{ [ \"$(date +%s)\" -lt \"$end\" ] || exit {EXIT_TIMEOUT}; exit \"$1\"; }}\n\
         bounded docker build --pull -t {tag} {file_arg}{ctx_arg} >\"$t/log\" 2>&1 && rc=0 || rc=$?; tail -c 24000 \"$t/log\"; [ \"$rc\" -eq 0 ] || failed \"$rc\"\n\
         bounded docker push {tag} >\"$t/log\" 2>&1 && rc=0 || rc=$?; tail -c 8000 \"$t/log\"; [ \"$rc\" -eq 0 ] || failed \"$rc\"\n",
        dir = src_dir(plan),
        inside = stay_inside(&must, &may),
        file_arg = if generated {
            "-f \"$t/Dockerfile.qalaa\" ".to_owned()
        } else if file.is_empty() {
            String::new()
        } else {
            format!("-f {} ", quote(&file))
        },
        ctx_arg = if ctx.is_empty() { ".".to_owned() } else { quote(&ctx) },
    ));
    Ok(Start { script: s, stdin })
}

/// Exit status when a build folder or Dockerfile resolves to a place outside the repository.
pub const EXIT_PATH_OUTSIDE: u32 = 16;

/// The build folder and the Dockerfile path of the plan, checked again here. Both stay
/// relative to the repository root; empty means the default.
fn build_paths(plan: &BuildPlan) -> Result<(String, String), String> {
    let ctx = parse_repo_path(&plan.context_dir).map_err(|_| unsafe_value("build folder"))?;
    let file =
        parse_repo_path(&plan.dockerfile_path).map_err(|_| unsafe_value("Dockerfile path"))?;
    Ok((ctx, file))
}

/// A script part that stops the build when one of the given paths, once symlinks are
/// resolved, is not inside the repository: a link in the repository must not lead the build
/// context to the builder's own files. Empty paths are skipped. A path in `optional` that
/// does not exist (not even as a link) is skipped too; an existing one is checked.
fn stay_inside(required: &[&str], optional: &[&str]) -> String {
    let list = |l: &[&str]| {
        l.iter()
            .filter(|p| !p.is_empty())
            .map(|p| quote(p))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let (req, opt) = (list(required), list(optional));
    if req.is_empty() && opt.is_empty() {
        return String::new();
    }
    let check = format!(
        "c=$(realpath -e -- \"$p\" 2>/dev/null) && case \"$c\" in \"$r\"|\"$r\"/*) ;; *) false;; esac \
         || {{ echo 'a build path leaves the repository' >&2; exit {EXIT_PATH_OUTSIDE}; }}"
    );
    let mut s = "r=$(pwd -P)\n".to_owned();
    if !req.is_empty() {
        s.push_str(&format!("for p in {req}; do {check}; done\n"));
    }
    if !opt.is_empty() {
        s.push_str(&format!(
            "for p in {opt}; do [ -e \"$p\" ] || [ -L \"$p\" ] || continue; {check}; done\n"
        ));
    }
    s
}

/// The exit and log part shared by the scripts that run a command in a container with a
/// time limit. `name` is a shell variable holding the container name.
fn wait_and_report(name: &str, secs: u64) -> String {
    format!(
        "code=$(timeout {secs} docker wait \"${name}\") && w=0 || w=$?\n\
         docker logs --tail 300 \"${name}\" 2>&1 | tail -c 24000\n\
         docker rm -f \"${name}\" >/dev/null 2>&1 || true\n\
         [ \"$w\" -eq 0 ] || exit {EXIT_TIMEOUT}\n\
         exit \"$code\"\n"
    )
}

/// Runs `plan.checks[index]` inside the pushed image. No network, no capabilities, no
/// secrets: the app's env is not given to a check.
pub fn check(plan: &BuildPlan, digest: &Digest, index: usize) -> Result<Start, String> {
    let cmd = plan
        .checks
        .get(index)
        .ok_or_else(|| unsafe_value("check index"))?;
    if cmd.chars().any(char::is_control) {
        return Err(unsafe_value("check command"));
    }
    let id = plan.short_id();
    let (mut s, stdin) = docker_prelude(plan, "docker rm -f \"$n\" >/dev/null 2>&1 || true; ")?;
    s.push_str(&format!(
        "n=qalaa-chk-{id}-{index}; docker rm -f \"$n\" >/dev/null 2>&1 || true\n\
         docker run -d --name \"$n\" --network none --cap-drop ALL --security-opt no-new-privileges \
         --pids-limit 512 {img} sh -c {cmd} >/dev/null\n",
        img = quote(&plan.image_repo.with_digest(digest)),
        cmd = quote(cmd),
    ));
    s.push_str(&wait_and_report("n", plan.check_timeout.as_secs()));
    Ok(Start { script: s, stdin })
}

/// Exit status when the latest dump could not be restored.
pub const EXIT_RESTORE: u32 = 11;
/// Exit status when the throwaway database did not start.
pub const EXIT_DB_START: u32 = 12;
pub const MARK_RESTORED: &str = "QALAA-MIG:restored";
pub const MARK_EMPTY: &str = "QALAA-MIG:empty";

/// Runs the migration command against a throwaway Postgres on an internal Docker network
/// that has no route out. The database starts empty, or is restored first from
/// `~/.qalaa/dumps/<app>/latest.dump` (pg_restore) or `latest.sql` (psql) if one exists.
/// There is no password: the database is trust-authenticated, unreachable from outside
/// and removed at the end. The live database is never contacted.
pub fn migration(plan: &BuildPlan, digest: &Digest) -> Result<Start, String> {
    let m = plan
        .migration
        .as_ref()
        .ok_or_else(|| unsafe_value("migration"))?;
    if m.command.chars().any(char::is_control) {
        return Err(unsafe_value("migration command"));
    }
    let db_image = parse_db_image(&m.db_image).map_err(|_| unsafe_value("database image"))?;
    let id = plan.short_id();
    let dumps = format!("\"$HOME/.qalaa/dumps/\"{}", quote(plan.app.as_str()));
    let db_host = format!("qalaa-migdb-{id}");
    let cleanup = "docker rm -f \"$db\" \"$ap\" >/dev/null 2>&1 || true; \
                   docker network rm \"$net\" >/dev/null 2>&1 || true; ";
    let (mut s, stdin) = docker_prelude(plan, cleanup)?;
    s.push_str(&format!(
        "net=qalaa-mig-{id}; db=qalaa-migdb-{id}; ap=qalaa-migapp-{id}\n\
         docker network create --internal \"$net\" >/dev/null\n\
         docker run -d --name \"$db\" --network \"$net\" -e POSTGRES_HOST_AUTH_METHOD=trust \
         -e POSTGRES_USER=app -e POSTGRES_DB=app {dbimg} >/dev/null\n\
         i=0\n\
         until docker exec \"$db\" pg_isready -q -h 127.0.0.1 -U app -d app; do \
         i=$((i+1)); if [ \"$i\" -gt 90 ]; then echo 'the throwaway database did not start' >&2; exit {EXIT_DB_START}; fi; sleep 1; done\n\
         d={dumps}\n\
         if [ -f \"$d/latest.dump\" ]; then\n\
         docker exec -i \"$db\" pg_restore -U app -d app --no-owner --exit-on-error < \"$d/latest.dump\" \
         || {{ echo 'restoring the latest dump failed' >&2; exit {EXIT_RESTORE}; }}\n\
         echo {restored}\n\
         elif [ -f \"$d/latest.sql\" ]; then\n\
         docker exec -i \"$db\" psql -q -U app -d app -v ON_ERROR_STOP=1 < \"$d/latest.sql\" >/dev/null \
         || {{ echo 'restoring the latest dump failed' >&2; exit {EXIT_RESTORE}; }}\n\
         echo {restored}\n\
         else echo {empty}; fi\n\
         docker run -d --name \"$ap\" --network \"$net\" -e DATABASE_URL=postgres://app@{db_host}:5432/app \
         {img} sh -c {cmd} >/dev/null\n",
        dbimg = quote(&db_image),
        restored = quote(MARK_RESTORED),
        empty = quote(MARK_EMPTY),
        img = quote(&plan.image_repo.with_digest(digest)),
        cmd = quote(&m.command),
    ));
    s.push_str(&wait_and_report("ap", m.timeout.as_secs()));
    Ok(Start { script: s, stdin })
}

/// Points `latest` and `production` at the digest in the registry, without a rebuild, and
/// checks that both tags now show that digest.
pub fn promote(plan: &BuildPlan, digest: &Digest) -> Result<Start, String> {
    let (mut s, stdin) = docker_prelude(plan, "")?;
    let repo = plan.image_repo.as_str();
    let src = quote(&plan.image_repo.with_digest(digest));
    let d = quote(digest.as_str());
    s.push_str(&format!(
        "docker buildx imagetools create -t {latest} -t {prod} {src}\n\
         for ref in {latest} {prod}; do\n\
         docker buildx imagetools inspect \"$ref\" | grep -q {d} \
         || {{ echo \"the tag $ref does not show the pushed digest\" >&2; exit 14; }}\n\
         done\n\
         echo promoted\n",
        latest = quote(&format!("{repo}:latest")),
        prod = quote(&format!("{repo}:production")),
    ));
    Ok(Start { script: s, stdin })
}

/// Removes everything a build may have left, whatever stage it stopped at. Never fails.
pub fn cleanup(plan: &BuildPlan) -> String {
    let id = plan.short_id();
    format!(
        "rm -rf /dev/shm/qalaa-build-{id}; \
         for n in $(docker ps -aq --filter name=qalaa-chk-{id} --filter name=qalaa-migdb-{id} --filter name=qalaa-migapp-{id} 2>/dev/null); do \
         docker rm -f \"$n\" >/dev/null 2>&1; done; \
         docker network rm qalaa-mig-{id} >/dev/null 2>&1; exit 0"
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use qalaa_core::build::flow::MigrationPlan;
    use qalaa_core::build::{Branch, CommitSha, RepoUrl};
    use qalaa_core::deploy::{AppName, ImageRepo};
    use qalaa_core::secret::Secret;
    use uuid::Uuid;

    use super::*;

    const PASS: &str = "p4ss-w0rd-value";
    const KEY: &str = concat!(
        "-----BEGIN OPENSSH ",
        "PRIVATE KEY-----\nQUJD\n-----END OPENSSH ",
        "PRIVATE KEY-----\n"
    );

    fn digest() -> Digest {
        Digest::parse(&format!("sha256:{}", "7".repeat(64))).unwrap()
    }

    fn plan() -> BuildPlan {
        BuildPlan {
            build_id: Uuid::parse_str("a1b2c3d4-0000-4000-8000-000000000000").unwrap(),
            app: AppName::parse("web").unwrap(),
            repo_url: RepoUrl::parse("git@github.com:acme/web.git").unwrap(),
            branch: Branch::parse("main").unwrap(),
            sha: CommitSha::parse(&"a".repeat(40)).unwrap(),
            deploy_key: Some(Secret::new(KEY)),
            image_repo: ImageRepo::parse("registry.example/web").unwrap(),
            registry: Some(RegistryLogin {
                host: "registry.example".into(),
                username: "robot".into(),
                password: Secret::new(PASS),
            }),
            checks: vec!["npm test".into()],
            check_timeout: Duration::from_secs(120),
            migration: Some(MigrationPlan {
                command: "migrate up".into(),
                db_image: "postgres:16-alpine".into(),
                timeout: Duration::from_secs(90),
            }),
            auto_deploy: false,
            context_dir: String::new(),
            dockerfile_path: String::new(),
            fetch_submodules: false,
            source: Default::default(),
        }
    }

    /// Reads one single-quoted shell word back into its bytes, or None if the text has a
    /// bare metacharacter in it.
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

    fn all_scripts() -> Vec<Start> {
        let p = plan();
        vec![
            fetch(&p).unwrap(),
            build_push(&p).unwrap(),
            check(&p, &digest(), 0).unwrap(),
            migration(&p, &digest()).unwrap(),
            promote(&p, &digest()).unwrap(),
            inspect(&p).unwrap(),
            detect(&p).unwrap(),
        ]
    }

    #[test]
    fn a_generated_dockerfile_is_written_as_one_quoted_word_and_used_with_f() {
        let mut p = plan();
        let text = "FROM node:22-slim\nRUN [\"sh\",\"-c\",\"echo 'hi' && $(id)\"]\n";
        p.source.dockerfile = Some(text.into());
        let b = build_push(&p).unwrap().script;
        // The text is several lines, so read the word from the whole script, not the line.
        // The prelude has a `printf '%s'` of its own, so take the one just before the target.
        assert_eq!(b.matches(" > \"$t/Dockerfile.qalaa\"").count(), 1);
        let end = b.find(" > \"$t/Dockerfile.qalaa\"").unwrap();
        let start = b[..end].rfind("printf '%s' ").unwrap() + "printf '%s' ".len();
        assert_eq!(unquote(&b[start..end]).as_deref(), Some(text));
        assert!(b.contains("-f \"$t/Dockerfile.qalaa\" . >"));
        assert!(b.find("Dockerfile.qalaa").unwrap() < b.find("docker build").unwrap());
        // Without one, nothing about it is in the script.
        assert!(
            !build_push(&plan())
                .unwrap()
                .script
                .contains("Dockerfile.qalaa")
        );
    }

    #[test]
    fn inspect_prints_the_dockerfile_mark_or_a_listing_and_runs_nothing_from_the_repository() {
        let s = inspect(&plan()).unwrap().script;
        assert!(s.contains(
            "if [ -f 'Dockerfile' ] || [ -f 'dockerfile' ]; then echo QALAA-DOCKERFILE; exit 0; fi"
        ));
        assert!(s.contains("find . -maxdepth 2 -type f"));
        assert!(s.contains("[ ! -L \"$f\" ]") && s.contains("head -c 65536"));
        for f in qalaa_core::build::source::READ_FILES {
            assert!(s.contains(f), "{f}");
        }
        let mut p = plan();
        p.context_dir = "svc".into();
        let s = inspect(&p).unwrap().script;
        assert!(s.contains("if [ -f 'svc/Dockerfile' ] || [ -f 'svc/dockerfile' ]"));
        assert!(s.contains("cd 'svc'\nfind"));
        assert!(s.find("realpath").unwrap() < s.find("find .").unwrap());
        p.dockerfile_path = "docker/Dockerfile.prod".into();
        let s = inspect(&p).unwrap().script;
        // A configured path is exact (no lowercase twin), and it may be missing.
        assert!(s.contains("if [ -f 'docker/Dockerfile.prod' ]; then echo"));
        assert!(!s.contains("dockerfile'"));
        assert!(s.contains(
            "for p in 'docker/Dockerfile.prod'; do [ -e \"$p\" ] || [ -L \"$p\" ] || continue; c=$(realpath -e --"
        ));
        assert!(s.contains("for p in 'svc'; do c=$(realpath -e --"));
        p.context_dir = "../x".into();
        assert!(inspect(&p).is_err());
    }

    #[test]
    fn inspect_tests_the_files_detection_needs_outside_the_capped_listing() {
        let s = inspect(&plan()).unwrap().script;
        let probe = s.find("if [ -f \"$f\" ]; then echo \"P $f\"; fi").unwrap();
        assert!(s.find("head -n 500").unwrap() < probe);
        for f in qalaa_core::build::source::PROBE_FILES {
            assert!(s[..s.find("head -c 65536").unwrap()].contains(f), "{f}");
        }
        assert!(s.contains("public/index.php") && s.contains("yarn.lock"));
        // An existing empty manifest still gives an `F name:` record.
        assert!(s.contains("if [ -s \"$f\" ]; then head -c 65536"));
        assert!(s.contains("else echo \"F $f:\"; fi"));
    }

    #[test]
    fn a_missing_dockerfile_is_not_required_when_the_generated_one_is_used() {
        let mut p = plan();
        p.dockerfile_path = "docker/Dockerfile.prod".into();
        p.source.dockerfile = Some("FROM scratch\n".into());
        let b = build_push(&p).unwrap().script;
        assert!(b.contains("continue; c=$(realpath -e --"));
        assert!(!b.contains("for p in 'docker/Dockerfile.prod'; do c="));
        // The repository's own Dockerfile stays checked and required.
        p.source.dockerfile = None;
        let b = build_push(&p).unwrap().script;
        assert!(b.contains("for p in 'docker/Dockerfile.prod'; do c=$(realpath -e --"));
        assert!(!b.contains("continue;"));
    }

    #[test]
    fn detect_initialises_submodules_only_when_asked() {
        let off = detect(&plan()).unwrap().script;
        assert!(!off.contains("submodule update") && !off.contains(".gitmodules"));
        let mut p = plan();
        p.fetch_submodules = true;
        let on = detect(&p).unwrap().script;
        let clone = on.find("git clone -q --depth 1").unwrap();
        let update = on.find("git submodule update -q --init --force").unwrap();
        let find = on.find("find . -maxdepth 2").unwrap();
        assert!(clone < update && update < find);
        assert!(off.contains("echo \"C $(git -C \"$t/src\" rev-parse HEAD)\""));
        assert!(on.contains("cd \"$t/src\"\nif [ -f .gitmodules ]"));
        assert!(on.contains("GIT_ALLOW_PROTOCOL=https:ssh") && on.contains("grep -Eq"));
        // No commit is known in a shallow clone, so none is compared.
        assert!(!on.contains("git rev-parse HEAD"));
    }

    #[test]
    fn detect_clones_the_branch_shallow_with_the_same_checked_host_keys() {
        let d = detect(&plan()).unwrap();
        assert_eq!(String::from_utf8(d.stdin).unwrap(), KEY);
        assert!(d.script.contains(
            "git clone -q --depth 1 --no-tags --no-recurse-submodules --branch 'main' -- 'git@github.com:acme/web.git' \"$t/src\""
        ));
        assert!(d.script.contains("StrictHostKeyChecking=yes"));
        assert!(!d.script.contains("BEGIN OPENSSH"));
    }

    #[test]
    fn no_secret_is_ever_in_a_script() {
        for s in all_scripts() {
            assert!(!s.script.contains(PASS), "registry password in a script");
            assert!(!s.script.contains("robot"), "registry user in a script");
            assert!(!s.script.contains("BEGIN OPENSSH"), "key in a script");
            assert!(!s.script.contains("QUJD"));
        }
    }

    #[test]
    fn the_login_and_the_key_travel_on_stdin() {
        let p = plan();
        let b = build_push(&p).unwrap();
        assert_eq!(
            String::from_utf8(b.stdin).unwrap(),
            format!("robot\n{PASS}\n")
        );
        assert!(b.script.contains("--password-stdin"));
        assert!(!b.script.contains("--password "));
        let f = fetch(&p).unwrap();
        assert_eq!(String::from_utf8(f.stdin).unwrap(), KEY);
        assert!(!f.script.contains("-----"));
    }

    #[test]
    fn the_key_file_is_private_before_it_is_written_and_removed_by_a_trap() {
        let f = fetch(&plan()).unwrap();
        let umask = f.script.find("umask 077").unwrap();
        let write = f.script.find("cat > \"$t/key\"").unwrap();
        assert!(umask < write, "mode 600 must be set before the file exists");
        assert!(f.script.contains("chmod 600"));
        assert!(f.script.contains("/dev/shm/") && f.script.contains("trap 'rm -rf \"$t\"' EXIT"));
        assert!(f.script.contains("StrictHostKeyChecking=yes"));
        assert!(f.script.contains("GIT_TERMINAL_PROMPT=0"));
    }

    #[test]
    fn no_key_means_no_key_file() {
        let mut p = plan();
        p.deploy_key = None;
        let f = fetch(&p).unwrap();
        assert!(f.stdin.is_empty() && !f.script.contains("$t/key"));
    }

    #[test]
    fn fetch_checks_out_the_exact_commit_and_verifies_it() {
        let f = fetch(&plan()).unwrap();
        let sha = "a".repeat(40);
        assert!(f.script.contains(&format!(
            "checkout -q -f --detach --no-recurse-submodules '{sha}'"
        )));
        assert!(
            f.script
                .contains("git fetch -q --no-tags --no-recurse-submodules --force origin")
        );
        assert!(f.script.contains(&format!("= '{sha}' ]")));
        assert!(
            f.script
                .contains("git remote add origin 'git@github.com:acme/web.git'")
        );
        assert!(
            f.script
                .contains("'+refs/heads/main:refs/remotes/origin/main'")
        );
    }

    #[test]
    fn the_default_build_is_the_repository_root_and_its_dockerfile() {
        let b = build_push(&plan()).unwrap().script;
        assert!(b.contains(&format!(
            "docker build --pull -t 'registry.example/web:{}' . >",
            "a".repeat(40)
        )));
        assert!(!b.contains(" -f ") && !b.contains("realpath"));
    }

    #[test]
    fn a_build_folder_and_dockerfile_are_passed_quoted() {
        let mut p = plan();
        p.context_dir = "services/web".into();
        p.dockerfile_path = "docker/Dockerfile.prod".into();
        let b = build_push(&p).unwrap().script;
        assert!(b.contains(" -t 'registry.example/web:"));
        assert!(b.contains("-f 'docker/Dockerfile.prod' 'services/web' >"));
        assert!(b.contains("for p in 'services/web' 'docker/Dockerfile.prod'; do"));
        assert!(b.contains("realpath -e --") && b.contains(&format!("exit {EXIT_PATH_OUTSIDE}")));
        assert!(b.find("realpath").unwrap() < b.find("docker build").unwrap());

        p.context_dir = String::new();
        let only_file = build_push(&p).unwrap().script;
        assert!(only_file.contains("-f 'docker/Dockerfile.prod' . >"));
        p.context_dir = "svc".into();
        p.dockerfile_path = String::new();
        let only_ctx = build_push(&p).unwrap().script;
        assert!(only_ctx.contains("'svc' >") && !only_ctx.contains(" -f "));
    }

    #[test]
    fn a_hostile_build_path_is_refused_before_a_script_exists() {
        for bad in [
            "..", "../x", "a/../b", "/etc", "-v", "a b", "a;id", "$(id)", "`id`", "a'b", "a\nb",
        ] {
            let mut p = plan();
            p.context_dir = bad.into();
            assert!(build_push(&p).is_err(), "context {bad:?}");
            let mut p = plan();
            p.dockerfile_path = bad.into();
            assert!(build_push(&p).is_err(), "dockerfile {bad:?}");
        }
    }

    #[test]
    fn submodules_are_fetched_only_when_asked_and_only_over_https_or_ssh() {
        let off = fetch(&plan()).unwrap().script;
        for never in [
            "submodule update",
            "submodule sync",
            ".gitmodules",
            "GIT_ALLOW_PROTOCOL",
        ] {
            assert!(!off.contains(never), "{never}");
        }
        // Old submodule files are removed before the new commit is checked out.
        let deinit = off.find("git submodule deinit --all --force").unwrap();
        assert!(off.contains("|| true\nrm -rf .git/modules\n"));
        assert!(deinit < off.find("git fetch").unwrap());
        assert!(off.find("rm -rf .git/modules").unwrap() < off.find("checkout -q").unwrap());

        let mut p = plan();
        p.fetch_submodules = true;
        let on = fetch(&p).unwrap().script;
        let sha = format!("= '{}' ]", "a".repeat(40));
        let checkout = on.find("checkout -q -f --detach").unwrap();
        let update = on.find("git submodule update -q --init --force").unwrap();
        let verify_again = on.rfind(&sha).unwrap();
        assert!(checkout < update && update < verify_again, "verified after");
        assert!(on.contains("GIT_ALLOW_PROTOCOL=https:ssh"));
        assert!(on.contains(&format!("exit {EXIT_SUBMODULE_URL}")));
        let before = on.find("git submodule sync").unwrap();
        let check = on.find("grep -Eq").unwrap();
        assert!(check < before && before < update, "addresses checked first");
        assert!(
            on.find("GIT_ALLOW_PROTOCOL").unwrap() < before,
            "no fetch before the transports are limited"
        );
        // The same deploy key is the one already exported for the main fetch.
        assert!(on.find("GIT_SSH_COMMAND").unwrap() < update);
        assert!(!on.contains("--recursive"));
        assert!(
            !on.contains("submodule deinit"),
            "an enabled build keeps its clones"
        );
        assert!(on.contains("fetch -q --no-tags --no-recurse-submodules"));
        assert!(on.ends_with("of \"'main'\n"));
    }

    /// The pattern the script greps with, as a closed list of shapes it must reject.
    #[test]
    fn the_submodule_pattern_names_only_the_three_repository_shapes() {
        let re = SUBMODULE_LINE_RE;
        assert!(re.starts_with("^submodule") && re.ends_with(")$"));
        for shape in ["https://", "ssh://", "@"] {
            assert!(re.contains(shape), "{shape}");
        }
        // No alternative that could let a `file:`, `ext::`, `git:` or credentialed address
        // through, and no whitespace class.
        for never in ["file", "ext", "git:", "http:", r"\s", " |", ".*)"] {
            assert!(!re.contains(never), "{never}");
        }
        assert!(
            !SUBMODULE_LINE_RE.contains('\''),
            "it is single-quoted in the script"
        );
    }

    #[test]
    fn a_hostile_check_command_stays_one_inert_word() {
        for hostile in [
            "a; rm -rf /",
            "$(id)",
            "`id`",
            "a' ; id ; '",
            "a && b | c > /etc/passwd",
            "\"; id; \"",
            "-v /:/host",
        ] {
            let mut p = plan();
            p.checks = vec![hostile.into()];
            let s = check(&p, &digest(), 0).unwrap().script;
            let marker = "sh -c ";
            let at = s.find(marker).unwrap() + marker.len();
            let word = s[at..].split(" >/dev/null").next().unwrap();
            assert_eq!(unquote(word).as_deref(), Some(hostile), "{hostile:?}");
        }
    }

    #[test]
    fn control_characters_in_a_command_are_refused() {
        let mut p = plan();
        p.checks = vec!["a\nb".into()];
        assert!(check(&p, &digest(), 0).is_err());
        assert!(check(&p, &digest(), 5).is_err(), "no such check");
        let mut p = plan();
        p.migration.as_mut().unwrap().command = "a\u{0}b".into();
        assert!(migration(&p, &digest()).is_err());
    }

    #[test]
    fn a_hostile_db_image_or_registry_is_refused() {
        for bad in ["-v /:/h", "a b", "a;id", "$(id)", ""] {
            let mut p = plan();
            p.migration.as_mut().unwrap().db_image = bad.into();
            assert!(migration(&p, &digest()).is_err(), "{bad:?}");
        }
        let mut p = plan();
        p.registry = Some(RegistryLogin {
            host: "a;id".into(),
            username: "u".into(),
            password: Secret::new("p"),
        });
        assert!(build_push(&p).is_err());
        p.registry = Some(RegistryLogin {
            host: "ok.example".into(),
            username: "u".into(),
            password: Secret::new("line1\nline2"),
        });
        assert!(
            build_push(&p).is_err(),
            "a newline would break the stdin protocol"
        );
    }

    #[test]
    fn checks_run_isolated_with_a_time_limit_in_the_pushed_image() {
        let c = check(&plan(), &digest(), 0).unwrap().script;
        assert!(c.contains("--network none") && c.contains("--cap-drop ALL"));
        assert!(c.contains("no-new-privileges"));
        assert!(c.contains(&format!("'registry.example/web@{}'", digest().as_str())));
        assert!(c.contains("timeout 120 docker wait"));
        assert!(c.contains(&format!("exit {EXIT_TIMEOUT}")));
        assert!(!c.contains(" -e "), "no env, so no secret, reaches a check");
        assert!(
            c.contains("docker rm -f \"$n\""),
            "removed after, and by the trap"
        );
    }

    #[test]
    fn the_migration_uses_a_throwaway_database_on_an_internal_network() {
        let m = migration(&plan(), &digest()).unwrap().script;
        assert!(m.contains("docker network create --internal"));
        assert!(m.contains("POSTGRES_HOST_AUTH_METHOD=trust"));
        assert!(!m.contains("POSTGRES_PASSWORD"));
        assert!(m.contains("--network \"$net\""));
        assert!(
            !m.contains("--publish") && !m.contains(" -p 5"),
            "no published port"
        );
        assert!(m.contains("'postgres:16-alpine'"));
        assert!(m.contains("DATABASE_URL=postgres://app@qalaa-migdb-a1b2c3d4:5432/app"));
        assert!(m.contains("timeout 90 docker wait"));
        let create = m.find("network create").unwrap();
        let run_db = m.find("docker run -d --name \"$db\"").unwrap();
        let restore = m.find("pg_restore").unwrap();
        let run_app = m.find("docker run -d --name \"$ap\"").unwrap();
        assert!(create < run_db && run_db < restore && restore < run_app);
        assert!(m.contains("latest.dump") && m.contains("latest.sql"));
        assert!(
            m.contains("docker network rm \"$net\""),
            "network removed by the trap"
        );
    }

    #[test]
    fn promote_tags_by_digest_without_a_build_and_verifies_both_tags() {
        let p = promote(&plan(), &digest()).unwrap().script;
        assert!(p.contains("docker buildx imagetools create -t 'registry.example/web:latest' -t 'registry.example/web:production'"));
        assert!(p.contains(&format!("'registry.example/web@{}'", digest().as_str())));
        assert!(!p.contains("docker build "), "no rebuild");
        assert!(p.contains("imagetools inspect") && p.contains("grep -q"));
    }

    #[test]
    fn build_pushes_the_sha_tag_and_the_cleanup_never_fails() {
        let b = build_push(&plan()).unwrap().script;
        assert!(b.contains(&format!(
            "docker push 'registry.example/web:{}'",
            "a".repeat(40)
        )));
        assert!(
            b.contains("docker login")
                && b.find("docker login").unwrap() < b.find("docker build").unwrap()
        );
        assert!(
            b.contains("DOCKER_CONFIG=\"$t/docker\""),
            "a private config, in tmpfs"
        );
        let c = cleanup(&plan());
        assert!(c.ends_with("exit 0"));
        assert!(c.contains("qalaa-chk-a1b2c3d4") && c.contains("qalaa-mig-a1b2c3d4"));
    }

    /// Runs the build and push lines in a real shell, with `docker` replaced by a function
    /// and the deadline cut to one second.
    #[cfg(unix)]
    #[test]
    fn a_build_or_push_past_the_deadline_is_stopped_and_exits_as_a_time_out() {
        let script = build_push(&plan()).unwrap().script;
        let tail = &script[script.find("end=$((").unwrap()..];
        // Only the case that must time out gets a short deadline: the clock counts whole
        // seconds, so one second can pass before even a command that fails at once.
        let run = |secs: u64, docker: &str| {
            let tail = tail.replace(&format!("+ {REMOTE_BUILD_SECS}))"), &format!("+ {secs}))"));
            let t = std::env::temp_dir().join(format!("qalaa-t-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&t).unwrap();
            std::fs::write(t.join("docker"), format!("#!/bin/sh\n{docker}\n")).unwrap();
            let status = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("chmod +x \"$t/docker\"; PATH=\"$t:$PATH\"\n{tail}"))
                .env("t", &t)
                .status()
                .unwrap();
            std::fs::remove_dir_all(&t).unwrap();
            status.code().unwrap()
        };
        assert_eq!(run(60, "exit 0"), 0);
        assert_eq!(run(60, "exit 3"), 3);
        assert_eq!(
            run(1, "exec sleep 20"),
            i32::try_from(EXIT_TIMEOUT).unwrap()
        );
    }
}
