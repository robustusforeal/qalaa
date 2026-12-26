//! The deploy button. The handler only records the deployment and answers; the work
//! runs in a background task, so no request is held open on a slow image pull.

use std::collections::HashMap;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::ops_store as app_ops_store;
use qalaa_core::apps::{self, AppRecord, Begin, Finish};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::database::store as database_store;
use qalaa_core::deploy::flow::{self as deploy_flow, Plan, ScanPlan, Switch, SwitchError, Timing};
use qalaa_core::deploy::reconcile::{self as reconcile, Interrupted};
use qalaa_core::deploy::{AppName, ContainerSpec, Digest, HealthTarget, ImageRepo};
use qalaa_core::jobs::store as jobs_store;
use qalaa_core::proxy::apply as proxy_apply;
use qalaa_core::proxy::store as proxy_store;
use qalaa_core::role::Role;
use qalaa_core::runtime::Runtime;
use qalaa_core::scan::store as scan_store;
use qalaa_core::scan::{Mode, Scanned, Severity};
use qalaa_core::stack::store as stack_store;
use qalaa_core::status::health_store;
use qalaa_core::store::{self, ServerRecord};
use qalaa_core::volumes::store as volumes_store;
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::approvals::{self, Verdict};
use crate::web::deploys::autorollback;
use crate::web::deploys::rollout::{self, Share};
use crate::web::html::{alert, app_done, page, redirect};
use crate::web::monitoring::alerts::{self, FailureAlert, Kind};
use crate::web::state::AppState;
use qalaa_core::i18n::Locale;

/// Longest the proxy step may take: one write and one read over SSH.
const PROXY_TIMEOUT: Duration = Duration::from_secs(60);
/// Between rounds of settling interrupted deploys.
const RECONCILE_PAUSE: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
pub struct DeployForm {
    digest: String,
    key: String,
    /// A checkbox the Owner can tick during a freeze window.
    #[serde(default)]
    override_freeze: String,
    /// A checkbox the Owner can tick to deploy although a blocking scan rule refuses.
    #[serde(default)]
    override_scan: String,
    /// Percent of the requests the new version starts with. Empty: all of them at once.
    #[serde(default)]
    share: String,
    #[serde(default)]
    sticky: String,
}

pub(in crate::web) fn refused(cx: &Ctx, status: StatusCode, key: &str) -> Response {
    page(
        cx.locale,
        status,
        "error.title",
        &nav(cx),
        &alert(cx.locale, key),
    )
}

/// An app row that stands for something else. The single-container deploy and rollback must
/// not run for it: a database would lose its volume, a stack runs from its compose file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::web) enum Managed {
    Database,
    Stack,
}

pub(in crate::web) async fn managed_kind(
    pool: &PgPool,
    id: Uuid,
) -> Result<Option<Managed>, sqlx::Error> {
    if database_store::is_database(pool, id).await? {
        return Ok(Some(Managed::Database));
    }
    Ok(stack_store::is_stack(pool, id)
        .await?
        .then_some(Managed::Stack))
}

/// For the panel: `Some(answer)` sends a database or a stack to its own page.
pub(in crate::web) async fn redirect_managed(
    st: &AppState,
    l: Locale,
    id: Uuid,
) -> Option<Response> {
    match managed_kind(&st.pool, id).await {
        Ok(None) => None,
        Ok(Some(Managed::Database)) => Some(redirect("/databases")),
        Ok(Some(Managed::Stack)) => Some(redirect(&format!("/stacks/{id}"))),
        Err(e) => Some(internal(l, format_args!("managed app check failed: {e}"))),
    }
}

pub async fn deploy_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<DeployForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let digest = match Digest::parse(f.digest.trim()) {
        Ok(d) => d,
        Err(k) => return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    let key = f.key.trim();
    if !(8..=128).contains(&key.len()) {
        return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, "deploy.bad_key");
    }
    if let Some(r) = redirect_managed(&st, cx.locale, id).await {
        return r;
    }
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(app)) => app,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get app failed: {e}"));
        }
    };
    let server = match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get server failed: {e}"));
        }
    };
    let share = match rollout::asked(&st, &cx, &app, &f.share, !f.sticky.is_empty()).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let scan_override = !f.override_scan.is_empty();
    if scan_override
        && let Err(r) = authorize(&st, &cx, Action::ManageDeployPolicy, &resource).await
    {
        return r;
    }
    let ask = !f.override_freeze.is_empty();
    match approvals::check(&st, id, &digest, a.info.user_id, who(a), ask, key).await {
        Ok(Verdict::Go) => {}
        Ok(Verdict::OtherPending) => {
            return refused(&cx, StatusCode::CONFLICT, "gate.other_pending");
        }
        Ok(Verdict::Frozen) => return refused(&cx, StatusCode::CONFLICT, "gate.frozen"),
        Ok(Verdict::Pending(request)) => {
            // The Owner who asked for the override keeps it for the approved deploy.
            if scan_override {
                st.scan_overrides.arm(request, a.info.user_id);
            }
            return app_done(id, "approval_requested");
        }
        Err(e) => {
            return internal(cx.locale, format_args!("deploy rules check failed: {e}"));
        }
    }
    let begin = apps::begin_deployment(&st.pool, id, digest.as_str(), key, a.info.user_id).await;
    match begin {
        Ok(Begin::Started(dep)) => {
            audit(
                &st,
                who(a),
                actions::DEPLOY_START,
                &resource,
                Outcome::Success,
                serde_json::json!({ "deployment": dep, "digest": digest.as_str() }),
            )
            .await;
            if scan_override {
                st.scan_overrides.arm(dep, a.info.user_id);
            }
            let job = Job {
                app,
                server,
                dep,
                digest,
                actor: who(a),
                rollback_of: None,
            };
            let task = st.clone();
            st.tasks.clone().job("deploy", async move {
                run_job_with(task, job, false, share).await
            });
            app_done(id, "deploy_queued")
        }
        // A repeated submit: show the deployment that already exists.
        Ok(Begin::Replay(_)) => app_done(id, "deploy_queued"),
        Ok(Begin::KeyReuse) => refused(&cx, StatusCode::CONFLICT, "deploy.key_reuse"),
        Ok(Begin::Busy) => refused(&cx, StatusCode::CONFLICT, "deploy.busy"),
        Err(e) => internal(cx.locale, format_args!("begin deployment failed: {e}")),
    }
}

/// One deployment to run. A rollback is the same job with `rollback_of` set.
pub(in crate::web) struct Job {
    pub app: AppRecord,
    pub server: ServerRecord,
    pub dep: Uuid,
    pub digest: Digest,
    pub actor: Option<(Uuid, Role)>,
    pub rollback_of: Option<Uuid>,
}

/// What to record when the run ends.
pub(in crate::web) struct Recorded {
    code: Option<&'static str>,
    error: Option<String>,
    logs: Option<String>,
    /// What the scan of the image found, when the app has a scan rule.
    scan: Option<Scanned>,
    /// The Owner who authorized an override of a refusing scan rule.
    override_by: Option<Uuid>,
}

impl Recorded {
    fn failed(code: &'static str, error: &str) -> Self {
        Self {
            code: Some(code),
            error: Some(error.to_owned()),
            logs: None,
            scan: None,
            override_by: None,
        }
    }
}

/// Runs the job. True when it succeeded and the outcome was recorded.
pub(in crate::web) async fn run_job(st: AppState, job: Job) -> bool {
    run_job_with(st, job, false, None).await
}

/// The same run for a recovery: with `hold` the container is started and health checked,
/// but no proxy route is pointed at it. The recovery switches the domains itself, last.
pub(in crate::web) async fn run_job_held(st: AppState, job: Job) {
    run_job_with(st, job, true, None).await;
}

#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
async fn run_job_with(st: AppState, job: Job, hold: bool, share: Option<Share>) -> bool {
    let resource = format!("app:{}", job.app.id);
    match apps::mark_running(&st.pool, job.dep).await {
        Ok(true) => {}
        other => {
            tracing::error!(
                app = %job.app.id,
                deployment = %job.dep,
                digest = job.digest.as_str(),
                result = ?other,
                "deployment could not start"
            );
            return false;
        }
    }
    let container = AppName::parse(&job.app.name)
        .map(|n| n.container_for(job.dep))
        .unwrap_or_default();
    let (ok, res) = execute(&st, &job, &container, hold, share).await;
    // A rollout that started is not finished: the deployment stays 'running' until the
    // Owner or an Admin promotes or aborts it.
    if ok && share.is_some() {
        if let Some(s) = &res.scan {
            record_scan(&st, &job, s, res.override_by).await;
        }
        return true;
    }
    let finish = Finish {
        id: job.dep,
        app: job.app.id,
        digest: job.digest.as_str(),
        container: &container,
        error_code: res.code,
        error: res.error.as_deref(),
        logs: res.logs.as_deref(),
    };
    let recorded = if hold {
        apps::finish_deployment_held(&st.pool, &finish, ok).await
    } else {
        apps::finish_deployment(&st.pool, &finish, ok).await
    };
    if let Some(s) = &res.scan {
        record_scan(&st, &job, s, res.override_by).await;
    }
    let landed = matches!(recorded, Ok(true));
    match recorded {
        Ok(true) => {}
        // The row stays pending or running until the next start marks it interrupted.
        other => tracing::error!(
            app = %job.app.id,
            deployment = %job.dep,
            digest = job.digest.as_str(),
            result = ?other,
            "deployment could not be recorded"
        ),
    }
    let rollback = job.rollback_of.is_some();
    audit(
        &st,
        job.actor,
        if rollback {
            actions::ROLLBACK_FINISH
        } else {
            actions::DEPLOY_FINISH
        },
        &resource,
        if ok { Outcome::Success } else { Outcome::Failure },
        serde_json::json!({ "deployment": job.dep, "digest": job.digest.as_str(), "code": res.code }),
    )
    .await;
    if !ok {
        alert_failure(&st, &job, &res, rollback);
    } else if landed && !hold && !rollback {
        // A rollback is never watched: two bad versions must not bounce each other.
        autorollback::watch_after_deploy(&st, job.app.id, job.dep, &job.digest, &container);
    }
    ok && landed
}

/// Saves what the scan found, and audits the Owner's override when it let the deploy through.
async fn record_scan(st: &AppState, job: &Job, s: &Scanned, authorized_by: Option<Uuid>) {
    if let Err(e) = scan_store::save_result(&st.pool, job.dep, job.app.id, s).await {
        tracing::error!(app = %job.app.id, deployment = %job.dep, error = %e, "scan result not saved");
    }
    if s.overridden {
        audit(
            st,
            job.actor,
            actions::DEPLOY_SCAN_OVERRIDE,
            &format!("app:{}", job.app.id),
            Outcome::Success,
            serde_json::json!({
                "deployment": job.dep,
                "authorized_by": authorized_by,
                "status": s.status.as_str(),
                "threshold": s.threshold.as_str(),
                "critical": s.report.count(Severity::Critical),
                "high": s.report.count(Severity::High),
            }),
        )
        .await;
    }
}

/// The scan the deploy runs, or `None` for an app without a rule. A rollback or a recovery
/// puts back a version that ran before, so it is scanned and recorded but never refused.
async fn scan_plan(
    st: &AppState,
    job: &Job,
    hold: bool,
) -> Result<(Option<ScanPlan>, Option<Uuid>), sqlx::Error> {
    let override_by = st.scan_overrides.take(job.dep);
    let mut policy = scan_store::get_policy(&st.pool, job.app.id).await?;
    if policy.mode == Mode::Off {
        return Ok((None, override_by));
    }
    if (hold || job.rollback_of.is_some()) && policy.mode == Mode::Block {
        policy.mode = Mode::Warn;
    }
    let plan = ScanPlan {
        policy,
        scanner: st.cfg.scanner_image.clone(),
        owner_override: override_by.is_some(),
    };
    Ok((Some(plan), override_by))
}

/// Queues the one failure mail. Runs after the outcome is recorded, in its own task, so
/// no mail problem can touch the deploy.
fn alert_failure(st: &AppState, job: &Job, res: &Recorded, rollback: bool) {
    let env = apps::open_env(&st.vault, job.app.id, &job.app.env_enc).unwrap_or_default();
    alerts::spawn_failure(
        st,
        FailureAlert {
            kind: if rollback {
                Kind::Rollback
            } else {
                Kind::Deploy
            },
            app_id: job.app.id,
            app: job.app.name.clone(),
            server: job.server.name.clone(),
            digest: job.digest.as_str().to_owned(),
            code: res.code.unwrap_or("unknown").to_owned(),
            error: res.error.clone().unwrap_or_default(),
        },
        env,
    );
}

/// Moves the app's routes to the new container once it is healthy. Apps without a
/// verified domain have no routes, so this does nothing for them.
struct ProxySwitch<'a, R> {
    st: &'a AppState,
    job: &'a Job,
    docker: &'a R,
    hold: bool,
    share: Option<Share>,
}

/// Answer of `apply_routes_recorded` for an app with nothing to route.
pub(in crate::web) const NO_ROUTES: &str = "no_routes";

/// Points the server's proxy at `container` for `app` and records it as the app's current
/// container. The error is the audit label and the reason. A failed record is only logged:
/// the routes are already live and the deploy carries on.
pub(in crate::web) async fn apply_routes<R: Runtime>(
    st: &AppState,
    docker: &R,
    app: Uuid,
    server: Uuid,
    container: &str,
) -> Result<String, (&'static str, String)> {
    let (applied, recorded) = apply_and_record(st, docker, app, server, container, false).await?;
    if let Err(e) = recorded {
        tracing::error!(%app, %server, error = %e, "current container not recorded");
    }
    Ok(applied)
}

/// Like `apply_routes`, but a failed record is an error, and an app with no verified domain is
/// only recorded (the answer is `NO_ROUTES`). The domain check, the route and the record all
/// happen under the same lock, so a domain verified meanwhile cannot be missed. The route and the record are
/// written under the same per-server proxy lock, so no other change on the server can
/// rebuild its routes from the old record in between.
pub(in crate::web) async fn apply_routes_recorded<R: Runtime>(
    st: &AppState,
    docker: &R,
    app: Uuid,
    server: Uuid,
    container: &str,
) -> Result<String, (&'static str, String)> {
    let (applied, recorded) = apply_and_record(st, docker, app, server, container, true).await?;
    recorded.map_err(|e| {
        (
            "record_failed",
            format!("the container could not be recorded: {e}"),
        )
    })?;
    Ok(applied)
}

/// How long the proxy gets to take over a route file with a rollout: it polls every 2 s.
const LOAD_ATTEMPTS: u32 = 10;
const LOAD_PAUSE: Duration = Duration::from_secs(1);

/// Why a rollout cannot work on a server, shown with the failed deployment.
pub(in crate::web) const NOT_LOADED: &str = "the proxy on this server did not take over the new \
    routes, so no request would reach the new version: update qalaa-proxy \
    (scripts/proxy-update.sh) or check its log (docker logs qalaa-proxy)";

/// Like `reapply`, and also checks that the running proxy serves the file. A proxy that is
/// too old for rollouts fails here with the label `not_loaded`.
pub(in crate::web) async fn reapply_confirmed<R: Runtime>(
    st: &AppState,
    docker: &R,
    server: Uuid,
) -> Result<String, (&'static str, String)> {
    let applied = reapply(st, docker, server).await?;
    let failed = |e: String| ("failed", e);
    let Some(wrote) = proxy_store::latest_applied(&st.pool, server)
        .await
        .map_err(|e| failed(e.to_string()))?
    else {
        return Ok(applied);
    };
    let loaded = proxy_apply::confirm_loaded(docker, &wrote.sha256, LOAD_ATTEMPTS, LOAD_PAUSE);
    match tokio::time::timeout(PROXY_TIMEOUT, loaded).await {
        Ok(Ok(true)) => Ok(applied),
        Ok(Ok(false)) => Err(("not_loaded", NOT_LOADED.to_owned())),
        Ok(Err(e)) => Err(failed(e.to_string())),
        Err(_) => Err(("timeout", "timed out".into())),
    }
}

/// Rewrites the server's routes from the database, without moving any app's current
/// container. The error is the audit label and the reason.
pub(in crate::web) async fn reapply<R: Runtime>(
    st: &AppState,
    docker: &R,
    server: Uuid,
) -> Result<String, (&'static str, String)> {
    let _one_at_a_time = st.proxy_locks.lock(server).await;
    let done = tokio::time::timeout(
        PROXY_TIMEOUT,
        proxy_apply::apply(&st.pool, docker, server, &HashMap::new()),
    )
    .await;
    match done {
        Ok(Ok(a)) => Ok(format!("{a:?}")),
        Ok(Err(e)) => Err(("failed", e.to_string())),
        Err(_) => Err(("timeout", "timed out".into())),
    }
}

/// Settles what deploys cut off by the last stop left behind, retrying while a server
/// cannot be reached. Nothing new is added until the next start, so it ends when done.
pub async fn reconcile_interrupted(st: AppState) {
    loop {
        match reconcile::pending(&st.pool).await {
            Ok(rows) if rows.is_empty() => return,
            Ok(rows) => {
                for row in rows {
                    settle_one(&st, &row).await;
                }
            }
            Err(e) => tracing::error!("interrupted deploys not read: {e}"),
        }
        tokio::time::sleep(RECONCILE_PAUSE).await;
    }
}

#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
async fn settle_one(st: &AppState, row: &Interrupted) {
    let server = match store::get_server(&st.pool, row.server).await {
        Ok(Some(s)) => s,
        other => {
            tracing::error!(app = %row.app, result = ?other, "server of an interrupted deploy unreadable");
            return;
        }
    };
    let _one_at_a_time = st.proxy_locks.lock(row.server).await;
    let docker = st.docker(&server);
    let done = tokio::time::timeout(PROXY_TIMEOUT, reconcile::settle(&st.pool, &docker, row)).await;
    match done {
        Ok(Ok(())) => {
            tracing::info!(app = %row.app, deployment = %row.deployment, "interrupted deploy settled")
        }
        Ok(Err(e)) => tracing::warn!(app = %row.app, "interrupted deploy not settled yet: {e}"),
        Err(_) => tracing::warn!(app = %row.app, "interrupted deploy not settled yet: timed out"),
    }
}

/// The label of a switch whose previous routes could not be confirmed.
pub(in crate::web) const UNRESTORED: &str = "unrestored";

/// After a failed or cut off apply: rewrites the previous routes, and says so when that
/// cannot be confirmed. The caller holds the server's proxy lock.
async fn put_back<R: Runtime>(
    st: &AppState,
    docker: &R,
    server: Uuid,
    (label, why): (&'static str, String),
) -> (&'static str, String) {
    let back = proxy_apply::restore_applied(&st.pool, docker, server);
    match tokio::time::timeout(PROXY_TIMEOUT, back).await {
        Ok(Ok(())) => (label, why),
        Ok(Err(e)) => (UNRESTORED, format!("{why}; putting the routes back: {e}")),
        Err(_) => (
            UNRESTORED,
            format!("{why}; putting the routes back timed out"),
        ),
    }
}

async fn apply_and_record<R: Runtime>(
    st: &AppState,
    docker: &R,
    app: Uuid,
    server: Uuid,
    container: &str,
    skip_unrouted: bool,
) -> Result<(String, Result<(), sqlx::Error>), (&'static str, String)> {
    let _one_at_a_time = st.proxy_locks.lock(server).await;
    if skip_unrouted {
        let domains = proxy_store::list_domains(&st.pool, app)
            .await
            .map_err(|e| ("failed", format!("the domains could not be read: {e}")))?;
        if !domains.iter().any(|d| d.verified) {
            let recorded = proxy_store::set_current_container(&st.pool, app, container).await;
            return Ok((NO_ROUTES.to_owned(), recorded));
        }
    }
    let overrides = HashMap::from([(app, container.to_owned())]);
    let done = tokio::time::timeout(
        PROXY_TIMEOUT,
        proxy_apply::apply(&st.pool, docker, server, &overrides),
    )
    .await;
    let applied = match done {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => return Err(put_back(st, docker, server, ("failed", e.to_string())).await),
        Err(_) => {
            let why = ("timeout", "timed out".to_owned());
            return Err(put_back(st, docker, server, why).await);
        }
    };
    // Recorded now, not only when the deploy finishes, so a proxy change made by
    // another app on this server a moment later already sees the new container.
    let recorded = proxy_store::set_current_container(&st.pool, app, container).await;
    Ok((format!("{applied:?}"), recorded))
}
/// How long a deploy waits for a scheduled job running in the container it replaces.
const JOB_WAIT: Duration = Duration::from_secs(10 * 60);
const JOB_POLL: Duration = Duration::from_secs(5);

impl<R: Runtime> Switch for ProxySwitch<'_, R> {
    async fn switch_to(&self, container: &str) -> Result<(), SwitchError> {
        if self.hold {
            return Ok(());
        }
        let app = &self.job.app;
        let resource = format!("app:{}", app.id);
        let applied = match self.share {
            Some(share) => rollout::start(self.st, self.docker, self.job, container, share).await,
            None => apply_routes(self.st, self.docker, app.id, app.server_id, container).await,
        };
        match applied {
            Ok(applied) => {
                self.audit_apply(&resource, Outcome::Success, &applied)
                    .await;
                Ok(())
            }
            Err((label, why)) => {
                self.audit_apply(&resource, Outcome::Failure, label).await;
                Err(if label == UNRESTORED {
                    SwitchError::Unsure(why)
                } else {
                    SwitchError::NotSwitched(why)
                })
            }
        }
    }

    async fn before_stop(&self) {
        let app = self.job.app.id;
        match jobs_store::wait_before_stop(&self.st.pool, app, JOB_WAIT, JOB_POLL).await {
            Ok(0) => {}
            Ok(n) => tracing::warn!(%app, "{n} scheduled job run(s) cut off by the deploy"),
            // The deploy goes on: the new version already has the traffic.
            Err(e) => tracing::error!(%app, "running jobs not read before the stop: {e}"),
        }
    }
}

impl<R: Runtime> ProxySwitch<'_, R> {
    async fn audit_apply(&self, resource: &str, outcome: Outcome, result: &str) {
        audit(
            self.st,
            self.job.actor,
            actions::PROXY_APPLY,
            resource,
            outcome,
            serde_json::json!({ "deployment": self.job.dep, "result": result }),
        )
        .await;
    }
}

#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the steps of one operation, each failure handled where it happens"
)]
async fn execute(
    st: &AppState,
    job: &Job,
    container: &str,
    hold: bool,
    share: Option<Share>,
) -> (bool, Recorded) {
    let app = &job.app;
    let Ok(repo) = ImageRepo::parse(&app.image_repo) else {
        return (
            false,
            Recorded::failed("invalid_config", "stored image is invalid"),
        );
    };
    let env = match apps::open_env(&st.vault, app.id, &app.env_enc) {
        Ok(e) => e,
        Err(e) => {
            tracing::error!(app = %app.id, deployment = %job.dep, error = %e, "cannot open the env");
            return (
                false,
                Recorded::failed("env_unreadable", "stored environment cannot be decrypted"),
            );
        }
    };
    let health = match health_store::get(&st.pool, app.id).await {
        Ok(Some(h)) => h,
        other => {
            tracing::error!(app = %app.id, deployment = %job.dep, result = ?other, "health settings unreadable");
            return (
                false,
                Recorded::failed("invalid_config", "stored health settings are unreadable"),
            );
        }
    };
    let limits = match app_ops_store::get_limits(&st.pool, app.id).await {
        Ok(Some(l)) => l,
        other => {
            tracing::error!(app = %app.id, deployment = %job.dep, result = ?other, "resource limits unreadable");
            return (
                false,
                Recorded::failed("invalid_config", "stored resource limits are unreadable"),
            );
        }
    };
    let mounts = match volumes_store::mounts(&st.pool, app.id).await {
        Ok(m) => m,
        Err(e) => {
            tracing::error!(app = %app.id, deployment = %job.dep, error = %e, "volumes unreadable");
            return (
                false,
                Recorded::failed("invalid_config", "stored volumes are unreadable"),
            );
        }
    };
    let (scan, override_by) = match scan_plan(st, job, hold).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(app = %app.id, deployment = %job.dep, error = %e, "scan rule unreadable");
            return (
                false,
                Recorded::failed("invalid_config", "stored scan rule is unreadable"),
            );
        }
    };
    let plan = Plan {
        spec: ContainerSpec {
            name: container.to_owned(),
            image: repo.with_digest(&job.digest),
            env,
            memory: limits.memory,
            cpus: limits.cpus,
            mounts,
        },
        health: HealthTarget {
            port: app.internal_port,
            path: health.path,
            expect: health.expect,
        },
        // A held deploy (recovery) is checked by the recovery after its data is restored: the
        // app may need that data to answer, and a failed check here would remove it first.
        check_health: health.enabled && !hold,
        // During a rollout the old container keeps its share, so it is not stopped here.
        old_container: app.current_container.clone().filter(|_| share.is_none()),
        scan,
    };
    let docker = st.docker(&job.server);
    let switch = ProxySwitch {
        st,
        job,
        docker: &docker,
        hold,
        share,
    };
    let timing = Timing {
        health_timeout: Duration::from_secs(health.timeout_secs.into()),
        ..Timing::default()
    };
    let out = deploy_flow::run_with_switch(&docker, &plan, &timing, &switch).await;
    match out.result {
        Ok(()) => (
            true,
            Recorded {
                code: None,
                error: out.detail,
                logs: None,
                scan: out.scan,
                override_by,
            },
        ),
        Err(f) => (
            false,
            Recorded {
                code: Some(f.code()),
                error: out.detail,
                logs: out.logs,
                scan: out.scan,
                override_by,
            },
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use qalaa_core::auth::crypto::SecretBox;
    use qalaa_core::runtime::{Health, RuntimeError};

    use super::*;
    use crate::web::config::Config;

    /// A server that keeps files in memory, or refuses every write.
    #[derive(Default)]
    struct Files {
        files: Mutex<HashMap<String, String>>,
        broken: bool,
    }

    impl Runtime for Files {
        async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), RuntimeError> {
            if self.broken {
                return Err(RuntimeError::Connection("down".into()));
            }
            let text = String::from_utf8_lossy(content).into_owned();
            self.files.lock().unwrap().insert(path.to_owned(), text);
            Ok(())
        }
        async fn read_file(&self, path: &str) -> Result<Option<String>, RuntimeError> {
            Ok(self.files.lock().unwrap().get(path).cloned())
        }
        async fn engine_version(&self) -> Result<String, RuntimeError> {
            unreachable!("not used by a route switch")
        }
        async fn pull(&self, _: &str) -> Result<(), RuntimeError> {
            unreachable!()
        }
        async fn start(&self, _: &ContainerSpec) -> Result<(), RuntimeError> {
            unreachable!()
        }
        async fn health(&self, _: &str, _: &HealthTarget) -> Result<Health, RuntimeError> {
            unreachable!()
        }
        async fn logs(&self, _: &str, _: u32) -> Result<String, RuntimeError> {
            unreachable!()
        }
        async fn stop(&self, _: &str) -> Result<(), RuntimeError> {
            unreachable!()
        }
        async fn scan(&self, _: &str, _: &str) -> Result<String, RuntimeError> {
            unreachable!()
        }
        async fn restart(&self, _: &str) -> Result<(), RuntimeError> {
            unreachable!()
        }
        async fn remove(&self, _: &str) -> Result<(), RuntimeError> {
            unreachable!()
        }
    }

    #[tokio::test]
    #[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
    async fn a_route_switch_records_the_container_only_when_the_server_took_the_routes() {
        let pool = qalaa_core::db::test_pool().await;
        let key = [Uuid::new_v4(), Uuid::new_v4()].map(|u| u.into_bytes());
        let vault = SecretBox::from_key_bytes(key.as_flattened()).unwrap();
        let st = AppState::new(pool.clone(), vault, Config::default());
        let tag = Uuid::new_v4().simple().to_string();
        let rec = ServerRecord {
            id: Uuid::nil(),
            name: format!("srv-{tag}"),
            host: "203.0.113.7".into(),
            port: 22,
            ssh_user: "deploy".into(),
            ssh_key_path: "/k".into(),
            host_key_fingerprint: "SHA256:test".into(),
        };
        assert!(store::add_server(&pool, &rec).await.unwrap());
        let servers = store::list_server_records(&pool).await.unwrap();
        let server = servers.iter().find(|s| s.name == rec.name).unwrap().id;
        let app = Uuid::new_v4();
        let env = apps::seal_env(&st.vault, app, &[]).unwrap();
        let new = apps::NewApp {
            id: app,
            name: &format!("app-{}", &tag[..12]),
            server_id: server,
            image_repo: "registry.example/web",
            digest: &format!("sha256:{}", "a".repeat(64)),
            port: 8080,
            health_path: "/",
            env_enc: &env,
        };
        apps::create_app(&pool, &new).await.unwrap();
        let domain = Uuid::new_v4();
        let host = format!("h{}.example.com", &tag[..12]);
        proxy_store::add_domain(&pool, domain, app, &host)
            .await
            .unwrap();
        assert!(proxy_store::set_verified(&pool, app, domain).await.unwrap());
        let current = || async {
            apps::get_app(&pool, app)
                .await
                .unwrap()
                .unwrap()
                .current_container
        };

        let down = Files {
            broken: true,
            ..Files::default()
        };
        assert!(
            apply_routes(&st, &down, app, server, "web-2")
                .await
                .is_err()
        );
        assert_eq!(current().await, None);

        let up = Files::default();
        apply_routes(&st, &up, app, server, "web-2").await.unwrap();
        assert_eq!(current().await.as_deref(), Some("web-2"));
        let routes = up.files.lock().unwrap();
        assert!(routes.values().any(|f| f.contains("web-2:8080")));
    }
}
