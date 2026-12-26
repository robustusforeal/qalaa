//! `BuildHost` over SSH: each build step is one script run on the builder server.

use std::time::Duration;

use qalaa_core::build::flow::{BuildHost, BuildPlan, MigrationSource, Pushed, StepError};
use qalaa_core::build::parse_pushed_digest;
use qalaa_core::deploy::Digest;
use qalaa_core::runtime::RuntimeError;

use crate::SshDocker;
use crate::buildcmd::{self, EXIT_TIMEOUT, MARK_RESTORED};

const _: () = assert!(buildcmd::REMOTE_BUILD_SECS < BUILD_LIMIT.as_secs());
use crate::cmd::Start;

const INSPECT_LIMIT: Duration = Duration::from_secs(3 * 60);
const FETCH_LIMIT: Duration = Duration::from_secs(10 * 60);
/// Build and push together: a large image on a slow link takes a while.
const BUILD_LIMIT: Duration = Duration::from_secs(45 * 60);
const PROMOTE_LIMIT: Duration = Duration::from_secs(5 * 60);
const CLEANUP_LIMIT: Duration = Duration::from_secs(2 * 60);
/// Added to a step's own time limit for starting, pulling and tidying up.
const CHECK_SLACK: Duration = Duration::from_secs(10 * 60);
/// The migration also starts a database and may restore a dump before its own limit begins.
const MIGRATION_SLACK: Duration = Duration::from_secs(30 * 60);

impl SshDocker {
    /// Runs one script. Output of both streams is the step output. Exit 0 is success,
    /// `EXIT_TIMEOUT` and an expired SSH limit are time-outs, anything else is a failure.
    async fn build_step(
        &self,
        s: Result<Start, String>,
        limit: Duration,
    ) -> Result<String, StepError> {
        let s = s.map_err(StepError::failed)?;
        let stdin = (!s.stdin.is_empty()).then_some(s.stdin.as_slice());
        match self.exec(&s.script, stdin, limit).await {
            Ok(out) => {
                let text = format!("{}{}", out.stdout, out.stderr);
                match out.code {
                    Some(0) => Ok(text),
                    Some(EXIT_TIMEOUT) => Err(StepError::timeout(text)),
                    Some(c) => Err(StepError::failed(format!("{text}\nexit status {c}"))),
                    None => Err(StepError::failed(format!("{text}\nno exit status"))),
                }
            }
            Err(RuntimeError::Command(m)) if m == "timed out" => {
                Err(StepError::timeout("the step ran past its time limit"))
            }
            Err(e) => Err(StepError::failed(e.to_string())),
        }
    }
}

impl SshDocker {
    /// A shallow clone of the plan's branch and a look at it, for the "detect" button. It
    /// returns what `BuildHost::inspect_source` returns. No commit is needed and no build
    /// folder is touched.
    pub async fn detect_source(&self, plan: &BuildPlan) -> Result<String, StepError> {
        self.build_step(buildcmd::detect(plan), INSPECT_LIMIT + CHECK_SLACK)
            .await
    }
}

impl BuildHost for SshDocker {
    async fn fetch_source(&self, plan: &BuildPlan) -> Result<String, StepError> {
        self.build_step(buildcmd::fetch(plan), FETCH_LIMIT).await
    }

    async fn inspect_source(&self, plan: &BuildPlan) -> Result<String, StepError> {
        self.build_step(buildcmd::inspect(plan), INSPECT_LIMIT)
            .await
    }

    async fn build_push(&self, plan: &BuildPlan) -> Result<Pushed, StepError> {
        let output = self
            .build_step(buildcmd::build_push(plan), BUILD_LIMIT)
            .await?;
        match parse_pushed_digest(&output) {
            Some(digest) => Ok(Pushed { digest, output }),
            None => Err(StepError::failed(format!(
                "{output}\nthe push did not report a digest"
            ))),
        }
    }

    async fn run_check(
        &self,
        plan: &BuildPlan,
        digest: &Digest,
        index: usize,
    ) -> Result<String, StepError> {
        let limit = plan.check_timeout + CHECK_SLACK;
        self.build_step(buildcmd::check(plan, digest, index), limit)
            .await
    }

    async fn dry_run_migration(
        &self,
        plan: &BuildPlan,
        digest: &Digest,
    ) -> Result<(MigrationSource, String), StepError> {
        let own = plan
            .migration
            .as_ref()
            .map_or(Duration::ZERO, |m| m.timeout);
        let out = self
            .build_step(buildcmd::migration(plan, digest), own + MIGRATION_SLACK)
            .await?;
        let source = if out.contains(MARK_RESTORED) {
            MigrationSource::Restored
        } else {
            MigrationSource::Empty
        };
        Ok((source, out))
    }

    async fn promote(&self, plan: &BuildPlan, digest: &Digest) -> Result<String, StepError> {
        self.build_step(buildcmd::promote(plan, digest), PROMOTE_LIMIT)
            .await
    }

    async fn cleanup(&self, plan: &BuildPlan) {
        let script = buildcmd::cleanup(plan);
        if let Err(e) = self.exec(&script, None, CLEANUP_LIMIT).await {
            // Nothing more can be done from here. The next build of the same id never
            // happens, and the leftovers are small and on tmpfs.
            tracing::warn!("cleanup of build {} failed: {e}", plan.build_id);
        }
    }
}
