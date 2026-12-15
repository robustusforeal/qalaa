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
use super::backup_worker::now_secs;
use super::common::audit;
use super::monitor_worker::check_rules;
use super::servers::docker_of;
use super::state::AppState;

const TICK: Duration = Duration::from_secs(60);
/// Job runs at once, across apps.
const JOB_SLOTS: usize = 4;
/// A server that could not be checked is tried again after this long.
const RETRY_SECS: i64 = 3600;
/// Images removed by one cleanup at most; the rest goes in the next one.
const MAX_IMAGES_PER_RUN: usize = 500;

/// Marks runs a stopped panel left running as failed, then starts the worker.
pub async fn start(st: AppState) -> Result<(), sqlx::Error> {
    let stale = jobs_store::fail_interrupted(&st.pool).await?
        + cleanup_store::fail_interrupted(&st.pool).await?;
    if stale > 0 {
        tracing::warn!(
            "{stale} job or cleanup run(s) were interrupted by the last stop and are marked failed"
        );
    }
    tokio::spawn(worker(st));
    Ok(())
}

async fn worker(st: AppState) {
    let slots = Arc::new(tokio::sync::Semaphore::new(JOB_SLOTS));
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
                tokio::spawn(async move {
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
                tokio::spawn(async move { scheduled_cleanup(&st, id).await });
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
                tokio::spawn(async move { scheduled_security(&st, id).await });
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

async fn run_job(st: &AppState, run: Claimed) {
    let resource = format!("app:{}", run.app_id);
    let (exit, output, error) = execute(st, &run).await;
    let recorded = jobs_store::finish_run(&st.pool, run.run_id, exit, &output, error).await;
    match recorded {
        Ok(true) => {}
        other => tracing::error!("job run {} could not be recorded: {other:?}", run.run_id),
    }
    let ok = exit == Some(0) && error.is_none();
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
    check_rules(st, &[job_obs(&run, ok)], now_secs()).await;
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
            (None, String::new(), Some("run_failed"))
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

async fn cleanup_steps(
    st: &AppState,
    server: &ServerRecord,
) -> Result<(CleanupOutcome, Analysis), String> {
    let docker = docker_of(server);
    let ssh = |what: &str, e: qalaa_core::runtime::RuntimeError| format!("{what}: {e}");
    let inv = cleanup::parse_inventory(
        &docker
            .cleanup_inventory()
            .await
            .map_err(|e| ssh("inventory", e))?,
    );
    let before = cleanup::df_total(&inv.df);
    let keep = cleanup_store::keep_set(&st.pool, server.id)
        .await
        .map_err(|e| format!("keep set: {e}"))?;
    let plan = cleanup::analyze(&inv, &keep, now_secs());

    let ids: Vec<String> = plan.containers.iter().map(|c| c.id.clone()).collect();
    let mut containers_removed = 0;
    for chunk in ids.chunks(REMOVE_CHUNK) {
        let out = docker
            .cleanup_remove_containers(chunk)
            .await
            .map_err(|e| ssh("containers", e))?;
        containers_removed += cleanup::count_removed_containers(&out);
    }
    let mut images_removed = 0;
    for chunk in plan
        .images
        .refs
        .iter()
        .take(MAX_IMAGES_PER_RUN)
        .cloned()
        .collect::<Vec<_>>()
        .chunks(REMOVE_CHUNK)
    {
        let out = docker
            .cleanup_remove_images(chunk)
            .await
            .map_err(|e| ssh("images", e))?;
        images_removed += cleanup::count_deleted_images(&out);
    }
    docker
        .cleanup_prune_cache()
        .await
        .map_err(|e| ssh("cache", e))?;
    let after = cleanup::parse_system_df(&docker.cleanup_df().await.map_err(|e| ssh("df", e))?);
    let outcome = CleanupOutcome {
        freed_bytes: cleanup::freed(before, cleanup::df_total(&after)),
        images_removed,
        containers_removed,
        cache_pruned: true,
    };
    Ok((outcome, plan))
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
    let result = cleanup_steps(st, server).await;
    let (finished, detail, ok) = match &result {
        Ok((o, plan)) => (
            cleanup_store::finish_run(&st.pool, run, Ok(o)).await,
            serde_json::json!({
                "run": run,
                "freed_bytes": o.freed_bytes,
                "images_removed": o.images_removed,
                "containers_removed": o.containers_removed,
                "images_planned": plan.images.refs.len(),
            }),
            true,
        ),
        Err(e) => {
            tracing::error!("cleanup of {} failed: {e}", server.name);
            (
                cleanup_store::finish_run(&st.pool, run, Err("ssh_failed")).await,
                serde_json::json!({ "run": run, "code": "ssh_failed" }),
                false,
            )
        }
    };
    if !matches!(finished, Ok(true)) {
        tracing::error!("cleanup run {run} could not be recorded: {finished:?}");
    }
    audit(
        st,
        by,
        actions::CLEANUP_FINISH,
        &resource,
        if ok {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        detail,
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

/// What the alert rules read: 1 for a passing check, 0 for a check that just turned from
/// pass to warn. A check that is still warn, or unknown, says nothing, so an alert is sent
/// once per turn and resolves when the check passes again.
pub fn security_obs(server: &ServerRecord, checks: &[Check], turned: &[&str]) -> Vec<Obs> {
    checks
        .iter()
        .filter_map(|c| {
            let value = match c.status {
                Status::Pass => 1.0,
                Status::Warn if turned.contains(&c.id) => 0.0,
                _ => return None,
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
    check_rules(st, &security_obs(server, &checks, &turned), now_secs()).await;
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
    fn only_a_turn_to_warn_alerts_and_a_pass_resolves() {
        let checks = [
            check("updates", Status::Warn),
            check("reboot", Status::Warn),
            check("firewall", Status::Pass),
            check("ports", Status::Unknown),
        ];
        let obs = security_obs(&server(), &checks, &["updates"]);
        let by: Vec<(&str, f64)> = obs
            .iter()
            .map(|o| (o.target.rsplit(':').next().unwrap(), o.value))
            .collect();
        assert_eq!(by, [("updates", 0.0), ("firewall", 1.0)]);
        assert!(
            obs.iter()
                .all(|o| o.metric == "security_ok" && o.app_id.is_none())
        );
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
