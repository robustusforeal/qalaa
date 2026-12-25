//! The build worker. It takes queued builds from Postgres (the queue is the `builds`
//! table, so nothing is lost across a restart), runs each one on its builder server
//! through the build state machine, and records the result. The database allows one
//! running build per app, so two builds of one app never overlap.

use std::sync::Arc;
use std::time::Duration;

use qalaa_core::apps::{self, AppRecord, Begin};
use qalaa_core::audit::Outcome;
use qalaa_core::build::{Branch, CommitSha, RepoUrl, parse_repo_path, registry_host_of};
use qalaa_core::build_flow::{self, BuildPlan, Deployer, Launch, MigrationPlan, RegistryLogin};
use qalaa_core::build_source::{Overrides, SourceBuild};
use qalaa_core::builds::{self, BuildConfig, BuildFinish, BuildRow, PlanLook, PlanSource};
use qalaa_core::deploy::{AppName, Digest, ImageRepo};
use qalaa_core::secret::Secret;
use qalaa_core::store::{self, ServerRecord};
use uuid::Uuid;

use super::actions;
use super::approvals::{self, Verdict};
use super::common::audit;
use super::deploy::{Job, run_job};
use super::servers::docker_of;
use super::state::AppState;

const IDLE_POLL: Duration = Duration::from_secs(5);

/// Marks builds a stopped panel left running as failed, then starts the worker.
pub async fn start(st: AppState) -> Result<(), sqlx::Error> {
    let stale = builds::fail_interrupted(&st.pool).await?;
    if stale > 0 {
        tracing::warn!("{stale} build(s) were interrupted by the last stop and are marked failed");
    }
    tokio::spawn(worker(st));
    Ok(())
}

async fn worker(st: AppState) {
    let slots = Arc::new(tokio::sync::Semaphore::new(st.cfg.build_concurrency));
    loop {
        let Ok(permit) = slots.clone().acquire_owned().await else {
            return;
        };
        match builds::claim_next(&st.pool).await {
            Ok(Some(row)) => {
                let st = st.clone();
                tokio::spawn(async move {
                    run_build(&st, row).await;
                    drop(permit);
                });
            }
            Ok(None) => {
                drop(permit);
                tokio::select! {
                    () = st.build_wake.notified() => {}
                    () = tokio::time::sleep(IDLE_POLL) => {}
                }
            }
            Err(e) => {
                tracing::error!("claiming a build failed: {e}");
                drop(permit);
                tokio::time::sleep(IDLE_POLL).await;
            }
        }
    }
}

/// A build that could not even start. The code is one of `build_flow::OTHER_CODES`.
pub(super) struct Refused(pub(super) &'static str, pub(super) String);

fn refuse(code: &'static str, why: impl Into<String>) -> Refused {
    Refused(code, why.into())
}

pub(super) async fn run_build(st: &AppState, row: BuildRow) {
    let resource = format!("app:{}", row.app_id);
    // Taken before the settings are read, so a preview started later counts as newer.
    let look = builds::next_plan_look(&st.pool).await;
    let (finish_code, outcome) = match prepare(st, &row).await {
        Ok((plan, app, server, cfg)) => {
            let docker = docker_of(&server);
            let deployer = AutoDeploy {
                st,
                app_id: app.id,
                build: row.id,
                requested_by: row.requested_by,
            };
            let out = build_flow::run(&docker, &deployer, &plan).await;
            // The plan detected for a repository without a Dockerfile is kept for the app,
            // so the build page shows what the next build will use.
            let kept = match (&out.detected, out.used_dockerfile) {
                (Some(d), _) => serde_json::to_value(d).ok(),
                (None, true) => Some(serde_json::json!({ "dockerfile": true })),
                (None, false) => None,
            };
            if let Some(json) = kept {
                let saved = match look {
                    Ok(number) => {
                        let look = PlanLook {
                            number,
                            source: PlanSource::Build,
                            commit: Some(&row.commit_sha),
                            config: &cfg,
                        };
                        builds::set_detected_plan(&st.pool, &look, &json).await
                    }
                    Err(e) => Err(e),
                };
                if let Err(e) = saved {
                    tracing::error!("build {}: the detected plan was not saved: {e}", row.id);
                }
            }
            (None, Ok(out))
        }
        Err(Refused(code, why)) => (Some(code), Err(why)),
    };

    let (ok, code, digest, migration, deploy, logs) = match &outcome {
        Ok(o) => (
            o.result.is_ok(),
            o.result.as_ref().err().map(|f| f.code()),
            o.pushed.as_ref().map(Digest::as_str),
            Some(o.migration.as_str()),
            Some(o.deploy.as_str()),
            Some(o.log.as_str()),
        ),
        Err(why) => (false, finish_code, None, None, None, Some(why.as_str())),
    };
    let done = BuildFinish {
        id: row.id,
        succeeded: ok,
        image_digest: digest,
        migration_result: migration,
        deploy_result: deploy,
        error_code: code,
        logs,
    };
    match builds::finish(&st.pool, &done).await {
        Ok(true) => {}
        other => tracing::error!("build {} could not be recorded: {other:?}", row.id),
    }
    audit(
        st,
        None,
        actions::BUILD_FINISH,
        &resource,
        if ok {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({
            "build": row.id, "commit": row.commit_sha, "code": code,
            "digest": digest, "migration": migration, "deploy": deploy,
        }),
    )
    .await;
}

/// Everything a build needs, validated, with secrets opened. Any problem is a refusal
/// recorded on the build, never a panic.
async fn prepare(
    st: &AppState,
    row: &BuildRow,
) -> Result<(BuildPlan, AppRecord, ServerRecord, BuildConfig), Refused> {
    let db = |what: &str, e: sqlx::Error| {
        tracing::error!("build {}: {what}: {e}", row.id);
        refuse("invalid_config", format!("{what} could not be read"))
    };
    let app = apps::get_app(&st.pool, row.app_id)
        .await
        .map_err(|e| db("the app", e))?
        .ok_or_else(|| refuse("invalid_config", "the app no longer exists"))?;
    let cfg = builds::get_config(&st.pool, row.app_id)
        .await
        .map_err(|e| db("the build settings", e))?
        .ok_or_else(|| refuse("invalid_config", "the app has no build settings"))?;
    let server_id = cfg
        .builder_server_id
        .ok_or_else(|| refuse("no_builder", "no builder server is chosen for this app"))?;
    let is_builder = builds::is_builder(&st.pool, server_id)
        .await
        .map_err(|e| db("the builder mark", e))?;
    let server = store::get_server(&st.pool, server_id)
        .await
        .map_err(|e| db("the builder server", e))?
        .filter(|_| is_builder)
        .ok_or_else(|| refuse("no_builder", "the chosen server is not a builder"))?;
    let plan = plan_of(st, row.id, &row.commit_sha, &app, &cfg).await?;
    Ok((plan, app, server, cfg))
}

/// The plan of a build of `commit`. `id` names its temporary files on the builder.
pub(super) async fn plan_of(
    st: &AppState,
    id: Uuid,
    commit: &str,
    app: &AppRecord,
    cfg: &BuildConfig,
) -> Result<BuildPlan, Refused> {
    let bad = |what: &str| refuse("invalid_config", format!("the stored {what} is not valid"));
    let image_repo = ImageRepo::parse(&app.image_repo).map_err(|_| bad("image repository"))?;
    let secret_err = |e: &dyn std::fmt::Display| {
        tracing::error!("build {id}: cannot open a stored secret: {e}");
        refuse("env_unreadable", "a stored secret cannot be decrypted")
    };
    let deploy_key: Option<Secret> = match &cfg.deploy_key_enc {
        Some(sealed) => {
            Some(builds::open_deploy_key(&st.vault, app.id, sealed).map_err(|e| secret_err(&e))?)
        }
        None => None,
    };
    let registry = match registry_host_of(image_repo.as_str()) {
        Some(host) => builds::registry_login(&st.pool, &st.vault, host)
            .await
            .map_err(|e| secret_err(&e))?
            .map(|(username, password)| RegistryLogin {
                host: host.to_owned(),
                username,
                password,
            }),
        None => None,
    };
    let migration = cfg.migration_cmd.as_ref().map(|command| MigrationPlan {
        command: command.clone(),
        db_image: cfg.migration_db_image.clone(),
        timeout: Duration::from_secs(u64::from(cfg.check_timeout_secs)),
    });
    Ok(BuildPlan {
        build_id: id,
        app: AppName::parse(&app.name).map_err(|_| bad("app name"))?,
        repo_url: RepoUrl::parse(&cfg.repo_url).map_err(|_| bad("repository address"))?,
        branch: Branch::parse(&cfg.branch).map_err(|_| bad("branch"))?,
        sha: CommitSha::parse(commit).ok_or_else(|| bad("commit"))?,
        deploy_key,
        image_repo,
        registry,
        checks: cfg.checks.clone(),
        check_timeout: Duration::from_secs(u64::from(cfg.check_timeout_secs)),
        migration,
        auto_deploy: cfg.auto_deploy,
        context_dir: parse_repo_path(&cfg.context_dir).map_err(|_| bad("build folder"))?,
        dockerfile_path: parse_repo_path(&cfg.dockerfile_path)
            .map_err(|_| bad("Dockerfile path"))?,
        fetch_submodules: cfg.fetch_submodules,
        source: SourceBuild {
            overrides: overrides_of(cfg),
            dockerfile: None,
        },
    })
}

/// The commands the user chose for a build without a Dockerfile.
pub(super) fn overrides_of(cfg: &BuildConfig) -> Overrides {
    Overrides {
        install: cfg.plan_install.clone(),
        build: cfg.plan_build.clone(),
        start: cfg.plan_start.clone(),
    }
}

/// Hands a digest that passed everything to the normal deploy flow: the same per-app
/// exclusion, health check, proxy switch and rollback record as a button press.
struct AutoDeploy<'a> {
    st: &'a AppState,
    app_id: Uuid,
    build: Uuid,
    /// Who queued the build, when a person did. They cannot approve its deploy.
    requested_by: Option<Uuid>,
}

impl Deployer for AutoDeploy<'_> {
    async fn deploy(&self, digest: &Digest) -> Result<Launch, String> {
        let st = self.st;
        let app = apps::get_app(&st.pool, self.app_id)
            .await
            .map_err(|e| format!("app not read: {e}"))?
            .ok_or("the app no longer exists")?;
        let server = store::get_server(&st.pool, app.server_id)
            .await
            .map_err(|e| format!("server not read: {e}"))?
            .ok_or("the app's server no longer exists")?;
        // The build id is the idempotency key: this build can start one deploy, ever.
        let key = format!("build-{}", self.build);
        let user = self.requested_by.unwrap_or_else(Uuid::nil);
        // The deploy rules apply to a build's deploy too. A freeze refuses it (the image stays
        // built and can be deployed by hand later); an approval rule queues it for a second
        // user, who is never the person who queued the build.
        match approvals::check(st, app.id, digest, user, None, false, &key).await {
            Ok(Verdict::Go) => {}
            Ok(Verdict::Frozen) => return Err("deploys of this app are frozen right now".into()),
            Ok(Verdict::Pending(_)) => return Ok(Launch::Waiting),
            Ok(Verdict::OtherPending) => {
                return Err("another deploy of this app already waits for approval".into());
            }
            Err(e) => return Err(format!("deploy rules not read: {e}")),
        }
        let begin = apps::begin_deployment(&st.pool, app.id, digest.as_str(), &key, user).await;
        match begin {
            Ok(Begin::Started(dep)) => {
                audit(
                    st,
                    None,
                    actions::DEPLOY_START,
                    &format!("app:{}", app.id),
                    Outcome::Success,
                    serde_json::json!({
                        "deployment": dep, "digest": digest.as_str(), "build": self.build,
                    }),
                )
                .await;
                let job = Job {
                    app,
                    server,
                    dep,
                    digest: digest.clone(),
                    actor: None,
                    rollback_of: None,
                };
                tokio::spawn(run_job(st.clone(), job));
                Ok(Launch::Started)
            }
            Ok(Begin::Replay(_)) => Ok(Launch::Started),
            Ok(Begin::KeyReuse) => Err("the deploy key was used for another digest".into()),
            Ok(Begin::Busy) => Err("another deploy of this app is running".into()),
            Err(e) => Err(format!("deploy not started: {e}")),
        }
    }
}
