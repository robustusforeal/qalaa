//! The worker for app jobs, Docker cleanup and the security checks. Once a minute (or when
//! woken by a button) it queues what is due and runs it. What must happen once is claimed
//! in Postgres: a job run is claimed with `UPDATE ... SKIP LOCKED` and a job never has two
//! runs (unique index), a cleanup never runs twice on a server (unique index), and the
//! security check keeps an in-process guard (it only reads, so a repeat would be harmless).
//! Qalaa runs as one instance, so the tick lives in-process like the backup scheduler.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use qalaa_core::audit::Outcome;
use qalaa_core::cleanup::{self, Analysis};
use qalaa_core::cleanup_store::{self, Outcome as CleanupOutcome};
use qalaa_core::jobs_store::{self, Claimed};
use qalaa_core::monitor::rules::Obs;
use qalaa_core::role::Role;
use qalaa_core::secchecks::{self, Check, Status};
use qalaa_core::security_store;
use qalaa_core::store::{self, ServerRecord};
use qalaa_ssh::REMOVE_CHUNK;
use uuid::Uuid;

use super::actions;
use super::common::audit;
use super::monitor_worker::check_rules;
use super::servers::docker_of;
use super::state::AppState;
use qalaa_core::clock::now_secs;

const TICK: Duration = Duration::from_secs(60);
/// Job runs at once, across apps.
const JOB_SLOTS: usize = 4;
/// A server that could not be checked is tried again after this long.
const RETRY_SECS: i64 = 3600;
/// Images removed by one cleanup at most; the rest goes in the next one.
const MAX_IMAGES_PER_RUN: usize = 500;
/// Tries for the write that closes a run.
const WRITE_TRIES: u32 = 10;
/// The wait between tries doubles up to this long (about four minutes in all).
const WRITE_WAIT_MAX: Duration = Duration::from_secs(60);

/// Marks runs a stopped panel left running as failed, then starts the worker.
pub async fn start(st: AppState) -> Result<(), sqlx::Error> {
    let jobs = jobs_store::fail_interrupted(&st.pool).await?;
    let cleanups = cleanup_store::fail_interrupted(&st.pool).await?;
    if !jobs.is_empty() || cleanups > 0 {
        tracing::warn!(
            "{} job and {cleanups} cleanup run(s) were interrupted by the last stop and are marked failed",
            jobs.len()
        );
    }
    // Like any other failed run, so a job whose run was cut short can still alert.
    let obs: Vec<Obs> = jobs.iter().map(|r| job_obs(r, false)).collect();
    // Retried in the background so a short database outage neither drops these alerts nor
    // holds up the panel's start. The worker starts only after, so a newer run of the same
    // job is never judged before the interrupted one.
    st.tasks.clone().job("interrupted job alerts", async move {
        if !obs.is_empty() {
            let checked = retry_write("interrupted job alerts", || {
                check_rules(&st, &obs, now_secs())
            })
            .await;
            if let Err(e) = checked {
                tracing::error!("interrupted job runs not checked against the alert rules: {e}");
            }
        }
        let slots = Arc::new(tokio::sync::Semaphore::new(JOB_SLOTS));
        st.tasks
            .clone()
            .worker("jobs", move || worker(st.clone(), slots.clone()));
    });
    Ok(())
}

async fn worker(st: AppState, slots: Arc<tokio::sync::Semaphore>) {
    let mut tried: HashMap<Uuid, i64> = HashMap::new();
    loop {
        tick(&st, &slots, &mut tried).await;
        tokio::select! {
            () = st.ops_wake.notified() => {}
            () = tokio::time::sleep(TICK) => {}
        }
    }
}

async fn tick(st: &AppState, slots: &Arc<tokio::sync::Semaphore>, tried: &mut HashMap<Uuid, i64>) {
    if st.tasks.stopping() {
        return;
    }
    let now = now_secs();
    match jobs_store::enqueue_due(&st.pool, now).await {
        Ok(n) if n > 0 => tracing::info!("{n} job run(s) queued"),
        Ok(_) => {}
        Err(e) => tracing::error!("queueing due jobs failed: {e}"),
    }
    loop {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            break;
        };
        match jobs_store::claim_next(&st.pool).await {
            Ok(Some(run)) => {
                let st = st.clone();
                st.tasks.clone().job("app job", async move {
                    run_job(&st, run).await;
                    drop(permit);
                    st.ops_wake.notify_one();
                });
            }
            Ok(None) => break,
            Err(e) => {
                tracing::error!("claiming a job run failed: {e}");
                break;
            }
        }
    }
    match cleanup_store::take_due(&st.pool, now).await {
        Ok(servers) => {
            for id in servers {
                let st = st.clone();
                st.tasks.clone().job("scheduled cleanup", async move {
                    scheduled_cleanup(&st, id).await
                });
            }
        }
        Err(e) => tracing::error!("queueing due cleanups failed: {e}"),
    }
    match security_store::due_servers(&st.pool, now - security_store::EVERY_SECS).await {
        Ok(servers) => {
            for id in servers {
                if tried.get(&id).is_some_and(|t| now - t < RETRY_SECS) {
                    continue;
                }
                tried.insert(id, now);
                let st = st.clone();
                st.tasks.clone().job("security check", async move {
                    scheduled_security(&st, id).await
                });
            }
        }
        Err(e) => tracing::error!("queueing due security checks failed: {e}"),
    }
}

// ---- jobs ------------------------------------------------------------------

/// The observation the alert rules read after a run: 1 when it succeeded, 0 when not.
pub fn job_obs(run: &Claimed, ok: bool) -> Obs {
    Obs {
        target: format!("app:{}/job:{}", run.app_id, run.job_id),
        label: format!("{} / {}", run.app_name, run.job_name),
        metric: "job_ok",
        value: f64::from(u8::from(ok)),
        server_id: run.server_id,
        app_id: Some(run.app_id),
    }
}

/// Tries a database write again a few times, so a short outage does not leave a finished
/// run marked `running` (which would block the next one). The work is never run again, only
/// the write.
async fn retry_write<T, F, Fut>(what: &str, write: F) -> Result<T, sqlx::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, sqlx::Error>>,
{
    retry_with(
        what,
        WRITE_TRIES,
        Duration::from_secs(1),
        WRITE_WAIT_MAX,
        write,
    )
    .await
}

async fn retry_with<T, F, Fut>(
    what: &str,
    tries: u32,
    first_wait: Duration,
    max_wait: Duration,
    mut write: F,
) -> Result<T, sqlx::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, sqlx::Error>>,
{
    let mut wait = first_wait;
    let mut last = None;
    for attempt in 1..=tries {
        match write().await {
            Ok(v) => return Ok(v),
            Err(e) => {
                tracing::error!("{what}: write failed (try {attempt} of {tries}): {e}");
                last = Some(e);
                if attempt < tries {
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(max_wait);
                }
            }
        }
    }
    Err(last.unwrap_or(sqlx::Error::PoolClosed))
}

async fn run_job(st: &AppState, run: Claimed) {
    let resource = format!("app:{}", run.app_id);
    let (exit, output, error) = execute(st, &run).await;
    let ok = exit == Some(0) && error.is_none();
    // The alert state is settled before the job is free again, so the next run of the same
    // job cannot be judged ahead of this one.
    let obs = [job_obs(&run, ok)];
    if let Err(e) = retry_write("job alerts", || check_rules(st, &obs, now_secs())).await {
        tracing::error!(
            "job run {} not checked against the alert rules: {e}",
            run.run_id
        );
    }
    if error == Some("timed_out") {
        // The process may still be running inside the container, and the unique index stops
        // covering this run once it is finished. Switching the job off first keeps the
        // schedule from queueing a second copy; a person switches it on again after looking.
        if let Err(e) = retry_write("job switch-off", || {
            jobs_store::disable_job(&st.pool, run.job_id)
        })
        .await
        {
            tracing::error!("job {} not switched off after a timeout: {e}", run.job_id);
        }
    }
    let recorded = retry_write("job run", || {
        jobs_store::finish_run(&st.pool, run.run_id, exit, &output, error)
    })
    .await;
    match recorded {
        Ok(true) => {}
        other => tracing::error!("job run {} could not be recorded: {other:?}", run.run_id),
    }
    audit(
        st,
        None,
        actions::JOB_FINISH,
        &resource,
        if ok {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({ "job": run.job_id, "run": run.run_id, "exit": exit, "code": error }),
    )
    .await;
}

/// Runs the command. `(exit status, output, error code)`; the code is set when the command
/// could not be run at all.
async fn execute(st: &AppState, run: &Claimed) -> (Option<i32>, String, Option<&'static str>) {
    let Some(container) = run.container.as_deref() else {
        return (None, String::new(), Some("no_container"));
    };
    let server = match store::get_server(&st.pool, run.server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return (None, String::new(), Some("no_server")),
        Err(e) => {
            tracing::error!("job server {} not read: {e}", run.server_id);
            return (None, String::new(), Some("no_server"));
        }
    };
    match docker_of(&server).run_job(container, &run.command).await {
        Ok(r) => (
            r.exit_code.map(|c| i32::try_from(c).unwrap_or(i32::MAX)),
            r.output,
            r.exit_code.is_none().then_some("no_exit_status"),
        ),
        Err(e) => {
            tracing::warn!("job {} on {} did not run: {e}", run.job_name, server.name);
            let timed_out =
                matches!(&e, qalaa_core::runtime::RuntimeError::Command(m) if m == "timed out");
            (
                None,
                String::new(),
                Some(if timed_out { "timed_out" } else { "run_failed" }),
            )
        }
    }
}

// ---- cleanup ---------------------------------------------------------------

async fn scheduled_cleanup(st: &AppState, server_id: Uuid) {
    let server = match store::get_server(&st.pool, server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return,
        Err(e) => return tracing::error!("cleanup server {server_id} not read: {e}"),
    };
    match cleanup_store::begin_run(&st.pool, server_id, "schedule", None).await {
        Ok(Some(run)) => run_cleanup(st, &server, run, None).await,
        Ok(None) => tracing::warn!(
            "a cleanup is still running on {}: this slot is skipped",
            server.name
        ),
        Err(e) => tracing::error!("cleanup of {} not started: {e}", server.name),
    }
}

/// The image plan made again from a new inventory and the current database state.
async fn fresh_image_plan(
    st: &AppState,
    docker: &qalaa_ssh::SshDocker,
    server: Uuid,
) -> Result<cleanup::ImagePlan, &'static str> {
    let text = docker.cleanup_inventory().await.map_err(|e| {
        tracing::warn!("cleanup re-check inventory failed: {e}");
        "ssh_failed"
    })?;
    let inv = cleanup::parse_inventory(&text);
    if !cleanup::consistent(&inv) {
        return Err("inventory_incomplete");
    }
    let keep = cleanup_store::keep_set(&st.pool, server)
        .await
        .map_err(|e| {
            tracing::error!("cleanup re-check keep set not read: {e}");
            "db_failed"
        })?;
    Ok(cleanup::analyze(&inv, &keep, now_secs()).images)
}

/// Runs the cleanup steps. Returns what was done and the error code of the first kind of
/// failure, if any: the numbers are recorded either way. A cache prune that Docker refuses
/// because another one is running is skipped, not a failure.
async fn cleanup_steps(
    st: &AppState,
    server: &ServerRecord,
) -> (CleanupOutcome, Analysis, Option<&'static str>) {
    let mut out = CleanupOutcome::default();
    let mut plan = Analysis::default();
    let docker = docker_of(server);
    let text = match docker.cleanup_inventory().await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("cleanup inventory of {} failed: {e}", server.name);
            return (out, plan, Some("ssh_failed"));
        }
    };
    let inv = cleanup::parse_inventory(&text);
    if !cleanup::consistent(&inv) {
        tracing::warn!("cleanup inventory of {} is incomplete", server.name);
        return (out, plan, Some("inventory_incomplete"));
    }
    let before = cleanup::df_total(&inv.df);
    let keep = match cleanup_store::keep_set(&st.pool, server.id).await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("cleanup keep set of {} not read: {e}", server.name);
            return (out, plan, Some("db_failed"));
        }
    };
    plan = cleanup::analyze(&inv, &keep, now_secs());

    let mut failed = false;
    let mut skipped = 0u32;
    let ids: Vec<String> = plan.containers.iter().map(|c| c.id.clone()).collect();
    for chunk in ids.chunks(REMOVE_CHUNK) {
        match docker.cleanup_remove_containers(chunk).await {
            Ok(r) => {
                let n = cleanup::count_removed_containers(&r.output);
                let done = cleanup::classify_removal(&r.output, r.ok(), n);
                out.containers_removed += n;
                skipped += done.skipped_in_use;
                failed |= done.failed > 0;
            }
            Err(e) => {
                tracing::warn!("removing containers on {} failed: {e}", server.name);
                return (out, plan, Some("ssh_failed"));
            }
        }
    }
    // Right before deleting, plan again from a new inventory and the database as it is now,
    // and remove only what both plans agree on. An image that got a container, was pinned
    // or became a rollback target in between is skipped.
    let planned: Vec<String> = plan
        .images
        .ids
        .iter()
        .take(MAX_IMAGES_PER_RUN)
        .cloned()
        .collect();
    let mut ids: Vec<String> = Vec::new();
    if !planned.is_empty() {
        let fresh = match fresh_image_plan(st, &docker, server.id).await {
            Ok(f) => f,
            Err(code) => return (out, plan, Some(code)),
        };
        let (go, dropped) = cleanup::still_removable(&planned, &fresh);
        skipped += dropped;
        ids = go;
    }
    for chunk in ids.chunks(REMOVE_CHUNK) {
        match docker.cleanup_remove_images(chunk).await {
            Ok(r) => {
                let n = cleanup::count_deleted_images(&r.output);
                let done = cleanup::classify_removal(&r.output, r.ok(), n);
                out.images_removed += n;
                skipped += done.skipped_in_use;
                failed |= done.failed > 0;
            }
            Err(e) => {
                tracing::warn!("removing images on {} failed: {e}", server.name);
                return (out, plan, Some("ssh_failed"));
            }
        }
    }
    match docker.cleanup_prune_cache().await {
        Ok(r) if r.ok() => out.cache_pruned = true,
        Ok(r) if cleanup::prune_already_running(&r.output) => {}
        Ok(_) => failed = true,
        Err(e) => {
            tracing::warn!("pruning the build cache on {} failed: {e}", server.name);
            return (out, plan, Some("ssh_failed"));
        }
    }
    match docker.cleanup_df().await {
        Ok(t) => {
            out.freed_bytes =
                cleanup::freed(before, cleanup::df_total(&cleanup::parse_system_df(&t)))
        }
        Err(e) => {
            tracing::warn!("reading the disk use of {} failed: {e}", server.name);
            return (out, plan, Some("ssh_failed"));
        }
    }
    if skipped > 0 {
        tracing::info!(
            "cleanup of {}: {skipped} item(s) skipped because they are in use",
            server.name
        );
    }
    (out, plan, failed.then_some("docker_failed"))
}

/// One cleanup on one server, for a run record that `begin_run` already made. Records the
/// result and audits it with the space freed.
pub(super) async fn run_cleanup(
    st: &AppState,
    server: &ServerRecord,
    run: i64,
    by: Option<(Uuid, Role)>,
) {
    let resource = format!("server:{}", server.id);
    let (outcome, plan, code) = cleanup_steps(st, server).await;
    let finished = retry_write("cleanup run", || {
        cleanup_store::finish_run(&st.pool, run, &outcome, code)
    })
    .await;
    if !matches!(finished, Ok(true)) {
        tracing::error!("cleanup run {run} could not be recorded: {finished:?}");
    }
    audit(
        st,
        by,
        actions::CLEANUP_FINISH,
        &resource,
        if code.is_none() {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({
            "run": run,
            "code": code,
            "freed_bytes": outcome.freed_bytes,
            "images_removed": outcome.images_removed,
            "containers_removed": outcome.containers_removed,
            "cache_pruned": outcome.cache_pruned,
            "images_planned": plan.images.ids.len(),
        }),
    )
    .await;
}

// ---- security checks -------------------------------------------------------

static CHECKING: LazyLock<Mutex<HashSet<Uuid>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// Held while a server is being checked; the next check of the same server is refused.
struct Checking(Uuid);

impl Checking {
    fn take(id: Uuid) -> Option<Self> {
        let mut set = CHECKING.lock().unwrap_or_else(PoisonError::into_inner);
        // Not `then_some`: that would build the guard when the insert fails, and its
        // `Drop` would remove the entry of the check that is really running.
        if set.insert(id) { Some(Self(id)) } else { None }
    }
}

impl Drop for Checking {
    fn drop(&mut self) {
        CHECKING
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// What the alert rules read: 1 for a passing check, 0 for a warning. The warning is sent
/// at every check, not only when it begins: a rule with a duration needs the value again to
/// see that it lasted, and an alert already firing is not sent twice (the rule engine
/// dedups). An unknown check says nothing, so silence never resolves or fires an alert.
pub fn security_obs(server: &ServerRecord, checks: &[Check]) -> Vec<Obs> {
    checks
        .iter()
        .filter_map(|c| {
            let value = match c.status {
                Status::Pass => 1.0,
                Status::Warn => 0.0,
                Status::Unknown => return None,
            };
            Some(Obs {
                target: format!("server:{}/security:{}", server.id, c.id),
                label: format!("{} / {}", server.name, c.id),
                metric: "security_ok",
                value,
                server_id: server.id,
                app_id: None,
            })
        })
        .collect()
}

/// Runs the checks on one server and stores the result. The error is an i18n key.
pub(super) async fn check_security(
    st: &AppState,
    server: &ServerRecord,
    by: Option<(Uuid, Role)>,
) -> Result<Vec<Check>, &'static str> {
    let Some(_guard) = Checking::take(server.id) else {
        return Err("security.error.busy");
    };
    let resource = format!("server:{}", server.id);
    let out = match docker_of(server).security_output().await {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!("security checks of {} did not run: {e}", server.name);
            audit(
                st,
                by,
                actions::SECURITY_FINISH,
                &resource,
                Outcome::Failure,
                serde_json::json!({ "code": "unreachable" }),
            )
            .await;
            return Err("security.error.unreachable");
        }
    };
    let checks = secchecks::evaluate(&out, server.port);
    let turned = security_store::save(&st.pool, server.id, &checks)
        .await
        .map_err(|e| {
            tracing::error!("security results of {} not stored: {e}", server.name);
            "error.internal"
        })?;
    audit(
        st,
        by,
        actions::SECURITY_FINISH,
        &resource,
        Outcome::Success,
        serde_json::json!({
            "warn": checks.iter().filter(|c| c.status == Status::Warn).count(),
            "unknown": checks.iter().filter(|c| c.status == Status::Unknown).count(),
            "turned": turned,
        }),
    )
    .await;
    if let Err(e) = check_rules(st, &security_obs(server, &checks), now_secs()).await {
        tracing::error!(
            "security checks not checked against the alert rules, the next check tries again: {e}"
        );
    }
    Ok(checks)
}

async fn scheduled_security(st: &AppState, server_id: Uuid) {
    match store::get_server(&st.pool, server_id).await {
        Ok(Some(server)) => {
            if let Err(key) = check_security(st, &server, None).await {
                tracing::warn!("scheduled security check of {} gave {key}", server.name);
            }
        }
        Ok(None) => {}
        Err(e) => tracing::error!("security server {server_id} not read: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> ServerRecord {
        ServerRecord {
            id: Uuid::from_u128(1),
            name: "srv-1".into(),
            host: "203.0.113.7".into(),
            port: 22,
            ssh_user: "deploy".into(),
            ssh_key_path: "/k".into(),
            host_key_fingerprint: "SHA256:test".into(),
        }
    }

    fn check(id: &'static str, status: Status) -> Check {
        Check {
            id,
            status,
            detail: String::new(),
        }
    }

    #[test]
    fn a_job_observation_is_one_when_it_succeeded() {
        let run = Claimed {
            run_id: Uuid::from_u128(1),
            job_id: Uuid::from_u128(2),
            job_name: "nightly".into(),
            command: "ls".into(),
            app_id: Uuid::from_u128(3),
            app_name: "web".into(),
            server_id: Uuid::from_u128(4),
            container: None,
        };
        let (ok, bad) = (job_obs(&run, true), job_obs(&run, false));
        assert_eq!((ok.value, bad.value), (1.0, 0.0));
        assert_eq!(ok.metric, "job_ok");
        assert_eq!(ok.target, bad.target, "one state per job");
        assert_eq!(ok.app_id, Some(Uuid::from_u128(3)));
        assert_eq!(ok.label, "web / nightly");
    }

    #[test]
    fn a_warning_keeps_being_reported_and_a_pass_resolves() {
        let checks = [
            check("updates", Status::Warn),
            check("reboot", Status::Warn),
            check("firewall", Status::Pass),
            check("ports", Status::Unknown),
        ];
        let obs = security_obs(&server(), &checks);
        let by: Vec<(&str, f64)> = obs
            .iter()
            .map(|o| (o.target.rsplit(':').next().unwrap(), o.value))
            .collect();
        assert_eq!(by, [("updates", 0.0), ("reboot", 0.0), ("firewall", 1.0)]);
        assert!(
            obs.iter()
                .all(|o| o.metric == "security_ok" && o.app_id.is_none())
        );
    }

    #[test]
    fn a_security_rule_with_a_duration_fires_while_the_warning_lasts() {
        use super::super::monitor_worker::evaluate;
        use qalaa_core::monitor::rules::{Op, Rule, Severity, State};
        let s = server();
        let checks = [check("updates", Status::Warn)];
        let rule = Rule {
            id: Uuid::from_u128(9),
            metric: "security_ok".into(),
            op: Op::Lt,
            threshold: 1.0,
            for_secs: 600,
            severity: Severity::Warning,
            cooldown_secs: 0,
            server_id: None,
            app_id: None,
            enabled: true,
        };
        let mut states: std::collections::HashMap<(Uuid, String), State> = Default::default();
        let obs = security_obs(&s, &checks);
        // The first check starts the timer, a later check (the warning is still there)
        // sees that it lasted and fires, and a third one does not fire again.
        let (e0, _) = evaluate(std::slice::from_ref(&rule), &mut states, &obs, 1_000);
        let (e1, _) = evaluate(std::slice::from_ref(&rule), &mut states, &obs, 1_700);
        let (e2, _) = evaluate(std::slice::from_ref(&rule), &mut states, &obs, 2_400);
        assert_eq!((e0.len(), e1.len(), e2.len()), (0, 1, 0));
        assert!(e1[0].fire);
        // The pass resolves it.
        let pass = security_obs(&s, &[check("updates", Status::Pass)]);
        let (e3, _) = evaluate(&[rule], &mut states, &pass, 3_000);
        assert!(e3.len() == 1 && !e3[0].fire);
    }

    #[tokio::test]
    async fn a_failed_write_is_tried_again_without_rerunning_anything() {
        let tries = std::sync::atomic::AtomicU32::new(0);
        let ms = Duration::from_millis(1);
        let r = retry_with("test", 5, ms, ms, || async {
            let n = tries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n < 2 {
                Err(sqlx::Error::PoolTimedOut)
            } else {
                Ok(n)
            }
        })
        .await;
        assert_eq!(r.unwrap(), 2);
        assert_eq!(tries.load(std::sync::atomic::Ordering::SeqCst), 3);
        let never = retry_with::<(), _, _>("test", 3, ms, ms, || async {
            Err(sqlx::Error::PoolTimedOut)
        })
        .await;
        assert!(never.is_err());
    }

    #[test]
    fn a_server_is_not_checked_twice_at_once() {
        let id = Uuid::from_u128(0xfeed);
        let first = Checking::take(id);
        assert!(first.is_some());
        assert!(Checking::take(id).is_none());
        drop(first);
        assert!(Checking::take(id).is_some());
    }
}
