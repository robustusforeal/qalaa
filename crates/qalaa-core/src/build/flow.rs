//! The build state machine, independent of how the builder server is reached.
//! Order: fetch the exact commit, build and push the image, run the check steps inside
//! it, dry-run the migration against a throwaway database, then tag `latest` and
//! `production` to the digest that was pushed (no rebuild) and, if the app asks for it,
//! hand that digest to the deploy flow. Any failure stops the job: nothing after it runs,
//! so a failed check or migration never promotes and never deploys.

use std::future::Future;
use std::time::Duration;

use uuid::Uuid;

use crate::build::source::{self as build_source, Resolved, SourceBuild, SourcePlan};
use crate::build::{Branch, CommitSha, LogBuf, RepoUrl};
use crate::deploy::{AppName, Digest, ImageRepo};
use crate::secret::Secret;

#[derive(Debug, Clone)]
pub struct RegistryLogin {
    pub host: String,
    pub username: String,
    pub password: Secret,
}

#[derive(Debug, Clone)]
pub struct MigrationPlan {
    /// Run inside the built image, with `DATABASE_URL` pointing at the throwaway database.
    pub command: String,
    /// The image of the throwaway database.
    pub db_image: String,
    pub timeout: Duration,
}

/// Everything one build needs, already validated. `Debug` hides the secrets.
#[derive(Debug, Clone)]
pub struct BuildPlan {
    pub build_id: Uuid,
    pub app: AppName,
    pub repo_url: RepoUrl,
    pub branch: Branch,
    pub sha: CommitSha,
    pub deploy_key: Option<Secret>,
    /// Where the image is pushed, without a tag: `<registry>/<app>`.
    pub image_repo: ImageRepo,
    pub registry: Option<RegistryLogin>,
    /// Commands run inside the built image, in order.
    pub checks: Vec<String>,
    /// The limit of each check.
    pub check_timeout: Duration,
    pub migration: Option<MigrationPlan>,
    pub auto_deploy: bool,
    /// Build context folder in the repository. Empty: the root. Checked again where it is
    /// put in a script.
    pub context_dir: String,
    /// Dockerfile path in the repository. Empty: `Dockerfile` in the context.
    pub dockerfile_path: String,
    /// Fetch git submodules after the commit is checked out.
    pub fetch_submodules: bool,
    /// The user's commands for a build without a Dockerfile, and the Dockerfile the flow
    /// generated from them. Only used when the repository has no Dockerfile.
    pub source: SourceBuild,
}

impl BuildPlan {
    /// The first eight characters of the build id, used to name temporary things.
    pub fn short_id(&self) -> String {
        self.build_id.simple().to_string()[..8].to_owned()
    }

    /// `repo:sha`, the tag the image is pushed under.
    pub fn sha_tag(&self) -> String {
        format!("{}:{}", self.image_repo.as_str(), self.sha.as_str())
    }
}

/// A step that did not finish well. `output` is what the step printed, for the log.
#[derive(Debug, Clone)]
pub struct StepError {
    pub timed_out: bool,
    pub output: String,
}

impl StepError {
    pub fn failed(output: impl Into<String>) -> Self {
        Self {
            timed_out: false,
            output: output.into(),
        }
    }

    pub fn timeout(output: impl Into<String>) -> Self {
        Self {
            timed_out: true,
            output: output.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Pushed {
    pub digest: Digest,
    pub output: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationSource {
    /// The throwaway database was restored from the latest dump first.
    Restored,
    /// No dump exists: the database started empty.
    Empty,
}

/// What the builder server does. The SSH implementation is in `qalaa-ssh`.
pub trait BuildHost: Send + Sync {
    /// Clones or fetches the repository and checks out exactly `plan.sha`.
    fn fetch_source(
        &self,
        plan: &BuildPlan,
    ) -> impl Future<Output = Result<String, StepError>> + Send;

    /// Looks at the checked-out source. Empty output, or the Dockerfile mark, means the
    /// repository has a Dockerfile and it is used as before; otherwise the output lists the
    /// files and the small files `build_source::READ_FILES`. A builder that cannot inspect
    /// keeps the default.
    fn inspect_source(
        &self,
        _plan: &BuildPlan,
    ) -> impl Future<Output = Result<String, StepError>> + Send {
        async { Ok(String::new()) }
    }

    /// Builds the image, pushes `repo:sha` and reports the digest the registry gave.
    fn build_push(
        &self,
        plan: &BuildPlan,
    ) -> impl Future<Output = Result<Pushed, StepError>> + Send;

    /// Runs `plan.checks[index]` inside the image `repo@digest`.
    fn run_check(
        &self,
        plan: &BuildPlan,
        digest: &Digest,
        index: usize,
    ) -> impl Future<Output = Result<String, StepError>> + Send;

    /// Runs the migration command against a throwaway database. Never the live one.
    fn dry_run_migration(
        &self,
        plan: &BuildPlan,
        digest: &Digest,
    ) -> impl Future<Output = Result<(MigrationSource, String), StepError>> + Send;

    /// Points `latest` and `production` at `digest` without rebuilding.
    fn promote(
        &self,
        plan: &BuildPlan,
        digest: &Digest,
    ) -> impl Future<Output = Result<String, StepError>> + Send;

    /// Removes the temporary files, containers and networks of this build. Always called.
    fn cleanup(&self, plan: &BuildPlan) -> impl Future<Output = ()> + Send;
}

/// What became of the deploy a build asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Launch {
    Started,
    /// A deploy rule holds it for a second user's approval: nothing is running yet.
    Waiting,
}

/// Starts the deploy flow for a digest that passed everything.
pub trait Deployer: Send + Sync {
    fn deploy(&self, digest: &Digest) -> impl Future<Output = Result<Launch, String>> + Send;
}

/// Why a build failed. The code is stable and stored with the build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Source,
    Build,
    Check,
    CheckTimeout,
    Migration,
    MigrationTimeout,
    Promote,
    /// No Dockerfile, and no usable build plan could be made from the source.
    Plan,
}

impl Failure {
    pub fn code(self) -> &'static str {
        match self {
            Failure::Source => "source_failed",
            Failure::Build => "build_failed",
            Failure::Check => "check_failed",
            Failure::CheckTimeout => "check_timeout",
            Failure::Migration => "migration_failed",
            Failure::MigrationTimeout => "migration_timeout",
            Failure::Promote => "promote_failed",
            Failure::Plan => "plan_failed",
        }
    }
}

/// Codes a build can carry that do not come from a step.
pub const OTHER_CODES: &[&str] = &[
    "interrupted",
    "no_builder",
    "invalid_config",
    "env_unreadable",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationState {
    Skipped,
    PassedEmpty,
    PassedRestored,
    Failed,
}

impl MigrationState {
    pub fn as_str(self) -> &'static str {
        match self {
            MigrationState::Skipped => "skipped",
            MigrationState::PassedEmpty => "passed_empty",
            MigrationState::PassedRestored => "passed_restored",
            MigrationState::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployState {
    NotRequested,
    Started,
    /// The deploy waits for approval. The build itself succeeded and promoted.
    Waiting,
    /// The deploy could not be started. The build itself still succeeded and promoted.
    Failed(String),
}

impl DeployState {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeployState::NotRequested => "not_requested",
            DeployState::Started => "started",
            DeployState::Waiting => "waiting",
            DeployState::Failed(_) => "failed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BuildOutcome {
    /// The digest that was built, checked and promoted, or why it was not.
    pub result: Result<Digest, Failure>,
    /// The digest as soon as it was pushed, even if a later step failed.
    pub pushed: Option<Digest>,
    pub migration: MigrationState,
    pub deploy: DeployState,
    /// The plan detected for a repository without a Dockerfile, before the user's overrides.
    pub detected: Option<SourcePlan>,
    /// The repository's own Dockerfile was used, after the inspect step looked for one.
    pub used_dockerfile: bool,
    pub log: String,
}

struct Progress {
    pushed: Option<Digest>,
    migration: MigrationState,
    detected: Option<SourcePlan>,
    used_dockerfile: bool,
}

pub async fn run<H: BuildHost, D: Deployer>(
    host: &H,
    deployer: &D,
    plan: &BuildPlan,
) -> BuildOutcome {
    let key = plan.deploy_key.as_ref().map(Secret::expose);
    let pass = plan.registry.as_ref().map(|r| r.password.expose());
    let secrets: Vec<&str> = key.into_iter().chain(pass).collect();
    let mut log = LogBuf::new(&secrets);
    let mut progress = Progress {
        pushed: None,
        migration: MigrationState::Skipped,
        detected: None,
        used_dockerfile: false,
    };
    let result = steps(host, plan, &mut log, &mut progress).await;
    host.cleanup(plan).await;

    let mut deploy = DeployState::NotRequested;
    if let (Ok(digest), true) = (&result, plan.auto_deploy) {
        deploy = match deployer.deploy(digest).await {
            Ok(Launch::Started) => DeployState::Started,
            Ok(Launch::Waiting) => DeployState::Waiting,
            Err(why) => {
                log.section("auto-deploy", &why);
                DeployState::Failed(why)
            }
        };
    }
    BuildOutcome {
        result,
        pushed: progress.pushed,
        migration: progress.migration,
        deploy,
        detected: progress.detected,
        used_dockerfile: progress.used_dockerfile,
        log: log.into_string(),
    }
}

async fn steps<H: BuildHost>(
    host: &H,
    plan: &BuildPlan,
    log: &mut LogBuf,
    progress: &mut Progress,
) -> Result<Digest, Failure> {
    match host.fetch_source(plan).await {
        Ok(out) => log.section("source", &out),
        Err(e) => {
            log.section("source failed", &e.output);
            return Err(Failure::Source);
        }
    }

    // Without a Dockerfile the plan is detected from the source and a Dockerfile is made.
    let mut generated = None;
    match host.inspect_source(plan).await {
        Ok(out) if out.trim().is_empty() => {}
        Ok(out) => match build_source::resolve(&out, &plan.source.overrides) {
            Ok(Resolved::Dockerfile) => {
                progress.used_dockerfile = true;
                log.section("build plan", "using the Dockerfile of the repository");
            }
            Ok(Resolved::Generated {
                detected,
                effective,
                dockerfile,
            }) => {
                log.section(
                    "build plan (no Dockerfile in the repository)",
                    &effective.describe(&plan.source.overrides),
                );
                progress.detected = Some(*detected);
                generated = Some(BuildPlan {
                    source: SourceBuild {
                        overrides: plan.source.overrides.clone(),
                        dockerfile: Some(dockerfile),
                    },
                    ..plan.clone()
                });
            }
            Err(why) => {
                log.section("build plan failed", &why);
                return Err(Failure::Plan);
            }
        },
        Err(e) => {
            log.section("build plan failed", &e.output);
            return Err(Failure::Plan);
        }
    }
    let plan = generated.as_ref().unwrap_or(plan);

    let pushed = match host.build_push(plan).await {
        Ok(p) => p,
        Err(e) => {
            log.section("build failed", &e.output);
            return Err(Failure::Build);
        }
    };
    log.section("build and push", &pushed.output);
    let digest = pushed.digest;
    progress.pushed = Some(digest.clone());

    for (i, cmd) in plan.checks.iter().enumerate() {
        let title = format!("check {}: {cmd}", i + 1);
        match host.run_check(plan, &digest, i).await {
            Ok(out) => log.section(&title, &out),
            Err(e) => {
                log.section(&format!("{title} FAILED"), &e.output);
                return Err(if e.timed_out {
                    Failure::CheckTimeout
                } else {
                    Failure::Check
                });
            }
        }
    }

    if plan.migration.is_some() {
        match host.dry_run_migration(plan, &digest).await {
            Ok((source, out)) => {
                progress.migration = match source {
                    MigrationSource::Restored => MigrationState::PassedRestored,
                    MigrationSource::Empty => MigrationState::PassedEmpty,
                };
                log.section("migration dry-run", &out);
            }
            Err(e) => {
                progress.migration = MigrationState::Failed;
                log.section("migration dry-run FAILED", &e.output);
                return Err(if e.timed_out {
                    Failure::MigrationTimeout
                } else {
                    Failure::Migration
                });
            }
        }
    }

    match host.promote(plan, &digest).await {
        Ok(out) => log.section("promote", &out),
        Err(e) => {
            log.section("promote failed", &e.output);
            return Err(Failure::Promote);
        }
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    fn d(c: char) -> Digest {
        Digest::parse(&format!("sha256:{}", c.to_string().repeat(64))).unwrap()
    }

    /// Records every call in order. `fail_at` names the step that fails.
    struct Fake {
        calls: Mutex<Vec<String>>,
        fail_at: Option<&'static str>,
        timeout: bool,
        source: MigrationSource,
        /// What `inspect_source` answers. `None`: empty, as a builder that cannot inspect.
        inspect: Option<String>,
        /// The generated Dockerfile `build_push` was given.
        built_with: Mutex<Option<String>>,
    }

    impl Fake {
        fn ok() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                fail_at: None,
                timeout: false,
                source: MigrationSource::Empty,
                inspect: None,
                built_with: Mutex::new(None),
            }
        }
        fn failing(step: &'static str) -> Self {
            Self {
                fail_at: Some(step),
                ..Self::ok()
            }
        }
        fn log(&self, s: impl Into<String>) {
            self.calls.lock().unwrap().push(s.into());
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn did(&self, prefix: &str) -> bool {
            self.calls().iter().any(|c| c.starts_with(prefix))
        }
        fn step(&self, name: &str) -> Result<String, StepError> {
            self.log(name);
            if self.fail_at == Some(name) {
                let out = "boom with hunter2hunter2".to_owned();
                return Err(if self.timeout {
                    StepError::timeout(out)
                } else {
                    StepError::failed(out)
                });
            }
            Ok(format!("{name} ok"))
        }
    }

    impl BuildHost for Fake {
        async fn fetch_source(&self, _: &BuildPlan) -> Result<String, StepError> {
            self.step("fetch")
        }
        async fn inspect_source(&self, _: &BuildPlan) -> Result<String, StepError> {
            self.log("inspect");
            Ok(self.inspect.clone().unwrap_or_default())
        }
        async fn build_push(&self, p: &BuildPlan) -> Result<Pushed, StepError> {
            *self.built_with.lock().unwrap() = p.source.dockerfile.clone();
            self.step("build")?;
            Ok(Pushed {
                digest: d('1'),
                output: "pushed".into(),
            })
        }
        async fn run_check(
            &self,
            _: &BuildPlan,
            digest: &Digest,
            i: usize,
        ) -> Result<String, StepError> {
            assert_eq!(digest, &d('1'), "checks run in the pushed image");
            self.step(&format!("check{i}"))
        }
        async fn dry_run_migration(
            &self,
            _: &BuildPlan,
            digest: &Digest,
        ) -> Result<(MigrationSource, String), StepError> {
            assert_eq!(digest, &d('1'));
            self.step("migrate").map(|o| (self.source, o))
        }
        async fn promote(&self, _: &BuildPlan, digest: &Digest) -> Result<String, StepError> {
            self.log(format!("promote {}", digest.as_str()));
            if self.fail_at == Some("promote") {
                return Err(StepError::failed("registry refused"));
            }
            Ok("tagged".into())
        }
        async fn cleanup(&self, _: &BuildPlan) {
            self.log("cleanup");
        }
    }

    struct Dep {
        calls: Mutex<Vec<String>>,
        fail: bool,
    }

    impl Dep {
        fn new(fail: bool) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                fail,
            }
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Deployer for Dep {
        async fn deploy(&self, digest: &Digest) -> Result<Launch, String> {
            self.calls.lock().unwrap().push(digest.as_str().to_owned());
            if self.fail {
                Err("busy".into())
            } else {
                Ok(Launch::Started)
            }
        }
    }

    fn plan(checks: &[&str], migration: bool, auto_deploy: bool) -> BuildPlan {
        BuildPlan {
            build_id: Uuid::new_v4(),
            app: AppName::parse("web").unwrap(),
            repo_url: RepoUrl::parse("https://github.com/acme/web.git").unwrap(),
            branch: Branch::parse("main").unwrap(),
            sha: CommitSha::parse(&"a".repeat(40)).unwrap(),
            deploy_key: None,
            image_repo: ImageRepo::parse("registry.example/web").unwrap(),
            registry: Some(RegistryLogin {
                host: "registry.example".into(),
                username: "robot".into(),
                password: Secret::new("hunter2hunter2"),
            }),
            checks: checks.iter().map(|c| (*c).to_owned()).collect(),
            check_timeout: Duration::from_secs(60),
            migration: migration.then(|| MigrationPlan {
                command: "migrate up".into(),
                db_image: "postgres:16-alpine".into(),
                timeout: Duration::from_secs(60),
            }),
            auto_deploy,
            context_dir: String::new(),
            dockerfile_path: String::new(),
            fetch_submodules: false,
            source: SourceBuild::default(),
        }
    }

    fn pos(calls: &[String], what: &str) -> usize {
        calls.iter().position(|c| c.starts_with(what)).unwrap()
    }

    #[tokio::test]
    async fn a_repository_without_a_dockerfile_is_built_from_a_detected_plan() {
        let mut host = Fake::ok();
        host.inspect =
            Some("P package.json\nF package.json:{\"scripts\":{\"start\":\"x\"}}\n".into());
        let mut p = plan(&[], false, false);
        p.source.overrides.install = "npm ci --ignore-scripts".into();
        let out = run(&host, &Dep::new(false), &p).await;
        assert!(out.result.is_ok());
        let df = host.built_with.lock().unwrap().clone().unwrap();
        assert!(df.contains("npm ci --ignore-scripts") && df.contains("npm start"));
        assert!(
            out.log
                .contains("== build plan (no Dockerfile in the repository) ==")
        );
        assert!(out.log.contains("overridden by the app settings: install"));
        assert_eq!(out.detected.unwrap().install, "npm install");

        // A Dockerfile in the repository is used as before: nothing generated, nothing saved.
        let mut host = Fake::ok();
        host.inspect = Some(format!("{}\n", build_source::MARK_DOCKERFILE));
        let out = run(&host, &Dep::new(false), &plan(&[], false, false)).await;
        assert!(out.result.is_ok() && out.detected.is_none() && out.used_dockerfile);
        assert!(host.built_with.lock().unwrap().is_none());

        // Nothing detectable stops the build before it builds.
        let mut host = Fake::ok();
        host.inspect = Some("P README.md\n".into());
        let out = run(&host, &Dep::new(false), &plan(&[], false, false)).await;
        assert_eq!(out.result, Err(Failure::Plan));
        assert!(!host.did("build"));
    }

    #[tokio::test]
    async fn a_clean_build_promotes_the_pushed_digest_in_order_and_deploys_it_once() {
        let (host, dep) = (Fake::ok(), Dep::new(false));
        let out = run(&host, &dep, &plan(&["t1", "t2"], true, true)).await;
        let promote = format!("promote {}", d('1').as_str());
        assert_eq!(out.result, Ok(d('1')));
        assert_eq!(out.migration, MigrationState::PassedEmpty);
        assert_eq!(out.deploy, DeployState::Started);
        assert_eq!(
            host.calls(),
            [
                "fetch",
                "inspect",
                "build",
                "check0",
                "check1",
                "migrate",
                promote.as_str(),
                "cleanup"
            ]
        );
        assert_eq!(dep.calls(), [d('1').as_str()], "the same digest, once");
    }

    #[tokio::test]
    async fn a_failing_check_stops_everything_after_it() {
        for timed_out in [false, true] {
            let mut host = Fake::failing("check1");
            host.timeout = timed_out;
            let dep = Dep::new(false);
            let out = run(&host, &dep, &plan(&["t1", "t2", "t3"], true, true)).await;
            let want = if timed_out {
                Failure::CheckTimeout
            } else {
                Failure::Check
            };
            assert_eq!(out.result, Err(want));
            assert!(!host.did("check2"), "later checks do not run");
            assert!(
                !host.did("migrate") && !host.did("promote"),
                "no migration, no promote"
            );
            assert!(dep.calls().is_empty(), "no deploy");
            assert!(host.did("cleanup"), "temporary things are removed anyway");
            assert_eq!(
                out.pushed,
                Some(d('1')),
                "the pushed digest is still recorded"
            );
        }
    }

    #[tokio::test]
    async fn a_failing_migration_dry_run_blocks_promote_and_deploy() {
        let (host, dep) = (Fake::failing("migrate"), Dep::new(false));
        let out = run(&host, &dep, &plan(&["t1"], true, true)).await;
        assert_eq!(out.result, Err(Failure::Migration));
        assert_eq!(out.migration, MigrationState::Failed);
        assert!(!host.did("promote") && dep.calls().is_empty());

        let mut host = Fake::failing("migrate");
        host.timeout = true;
        let out = run(&host, &Dep::new(false), &plan(&[], true, false)).await;
        assert_eq!(out.result, Err(Failure::MigrationTimeout));
    }

    #[tokio::test]
    async fn the_migration_runs_after_the_checks_and_before_promote() {
        let mut host = Fake::ok();
        host.source = MigrationSource::Restored;
        let out = run(&host, &Dep::new(false), &plan(&["t1"], true, false)).await;
        assert_eq!(out.migration, MigrationState::PassedRestored);
        let c = host.calls();
        assert!(pos(&c, "check0") < pos(&c, "migrate") && pos(&c, "migrate") < pos(&c, "promote"));
    }

    #[tokio::test]
    async fn source_and_build_failures_run_nothing_further() {
        let (host, dep) = (Fake::failing("fetch"), Dep::new(false));
        let out = run(&host, &dep, &plan(&["t1"], true, true)).await;
        assert_eq!(out.result, Err(Failure::Source));
        assert_eq!(host.calls(), ["fetch", "cleanup"]);

        let host = Fake::failing("build");
        let out = run(&host, &dep, &plan(&["t1"], true, true)).await;
        assert_eq!(out.result, Err(Failure::Build));
        assert_eq!(out.pushed, None);
        assert_eq!(host.calls(), ["fetch", "inspect", "build", "cleanup"]);
        assert!(dep.calls().is_empty());
    }

    #[tokio::test]
    async fn a_failed_promote_does_not_deploy() {
        let (host, dep) = (Fake::failing("promote"), Dep::new(false));
        let out = run(&host, &dep, &plan(&[], false, true)).await;
        assert_eq!(out.result, Err(Failure::Promote));
        assert!(dep.calls().is_empty());
    }

    #[tokio::test]
    async fn auto_deploy_off_never_deploys_and_no_migration_means_skipped() {
        let (host, dep) = (Fake::ok(), Dep::new(false));
        let out = run(&host, &dep, &plan(&[], false, false)).await;
        assert_eq!(out.result, Ok(d('1')));
        assert_eq!(
            (out.migration, out.deploy),
            (MigrationState::Skipped, DeployState::NotRequested)
        );
        assert!(dep.calls().is_empty() && !host.did("migrate"));
    }

    #[tokio::test]
    async fn a_deploy_that_cannot_start_is_reported_but_the_build_still_succeeded() {
        let (host, dep) = (Fake::ok(), Dep::new(true));
        let out = run(&host, &dep, &plan(&[], false, true)).await;
        assert_eq!(out.result, Ok(d('1')));
        assert_eq!(out.deploy, DeployState::Failed("busy".into()));
        assert!(out.log.contains("auto-deploy"));
    }

    #[tokio::test]
    async fn the_log_never_holds_the_registry_password() {
        let host = Fake::failing("check0");
        let out = run(&host, &Dep::new(false), &plan(&["t1"], false, false)).await;
        assert!(out.log.contains("boom with [redacted]"));
        assert!(!out.log.contains("hunter2"));
    }

    #[test]
    fn the_plan_debug_hides_secrets_and_names_are_derived() {
        let mut p = plan(&[], false, false);
        p.deploy_key = Some(Secret::new("KEYMATERIAL"));
        let shown = format!("{p:?}");
        assert!(!shown.contains("hunter2") && !shown.contains("KEYMATERIAL"));
        assert_eq!(p.short_id().len(), 8);
        assert_eq!(
            p.sha_tag(),
            format!("registry.example/web:{}", "a".repeat(40))
        );
    }

    #[test]
    fn every_stored_code_and_state_is_translated() {
        let failures = [
            Failure::Source,
            Failure::Build,
            Failure::Check,
            Failure::CheckTimeout,
            Failure::Migration,
            Failure::MigrationTimeout,
            Failure::Promote,
            Failure::Plan,
        ];
        let codes = failures
            .iter()
            .map(|f| f.code())
            .chain(OTHER_CODES.iter().copied());
        let keys = codes
            .map(|c| format!("builds.code.{c}"))
            .chain(
                ["queued", "running", "succeeded", "failed"].map(|s| format!("builds.status.{s}")),
            )
            .chain(
                [
                    MigrationState::Skipped,
                    MigrationState::PassedEmpty,
                    MigrationState::PassedRestored,
                    MigrationState::Failed,
                ]
                .map(|m| format!("builds.migration.{}", m.as_str())),
            )
            .chain(
                ["not_requested", "started", "waiting", "failed"]
                    .map(|s| format!("builds.deploy.{s}")),
            );
        let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
        for k in keys {
            assert!(ar.contains_key(&k) && en.contains_key(&k), "{k}");
        }
    }
}
