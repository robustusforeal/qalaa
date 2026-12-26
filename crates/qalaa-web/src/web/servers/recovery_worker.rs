//! Runs a recovery: the checklist the owner confirmed, one app at a time. Per app the steps
//! are move, deploy (held: nothing routes to it), restore each database and volume,
//! health check, and only then the domains. A failed step stops that app, marks the rest of
//! its steps skipped and leaves its domains alone; the next app goes on. Every step is
//! recorded before and after it runs, so a stopped panel takes the run up again where it
//! was: a step it left running is failed (a half-done deploy or restore is not repeated
//! blindly) and the apps that did not start yet run.

use std::future::Future;
use std::time::Duration;

use qalaa_core::apps::{self, Begin, DeployStatus};
use qalaa_core::audit::Outcome;
use qalaa_core::backup::job::{self, Failed, StoredBackup};
use qalaa_core::backup::records::{self as backups, backup_context};
use qalaa_core::backup::spec::RestoreSpec;
use qalaa_core::database::store as database_store;
use qalaa_core::deploy::{AppName, Digest, HealthTarget};
use qalaa_core::recovery::StepKind;
use qalaa_core::recovery::store::{self as recovery_store, Ended, Moved, Recovery, Step};
use qalaa_core::runtime::{Health, Runtime};
use qalaa_core::status::health_store;
use qalaa_core::store::{self, ServerRecord};
use uuid::Uuid;

use crate::web::actions;
use crate::web::backups::backup_worker::{prepare, server_of};
use crate::web::backups::databases;
use crate::web::common::audit;
use crate::web::deploys::deploy::{self, Job};
use crate::web::state::AppState;

const HEALTH_POLL: Duration = Duration::from_secs(2);
const DB_TRIES: u32 = 5;
const DB_RETRY_WAIT: Duration = Duration::from_secs(3);
const DB_RETRY_CAP: Duration = Duration::from_secs(60);
/// A scheduled backup of a moved target waits this long, so none is taken of data that
/// has not been restored yet (and its retention cannot prune the backup being restored).
const BACKUP_HOLD_SECS: i64 = 6 * 3600;
/// The same for a live move, which only needs to cover the route switch.
const SWITCH_HOLD_SECS: i64 = 15 * 60;
/// How often a move looks at the fresh backup it waits for.
const BACKUP_POLL: Duration = Duration::from_secs(3);

fn fail(code: &'static str, detail: impl Into<String>) -> Failed {
    Failed {
        code,
        detail: detail.into(),
    }
}

fn internal(what: &str, e: &dyn std::fmt::Display) -> Failed {
    tracing::error!("recovery: {what}: {e}");
    fail("internal", what)
}

/// How a step that did not fail ended.
enum Done {
    Ok(Option<String>),
    Skipped(&'static str),
}

/// Marks what a stopped panel left running as failed, then takes up the recoveries that
/// were running.
pub async fn start(st: AppState) -> Result<(), sqlx::Error> {
    let stale = recovery_store::fail_interrupted(&st.pool).await?;
    if stale > 0 {
        tracing::warn!("{stale} recovery step(s) were interrupted by the last stop and are failed");
    }
    for id in recovery_store::running_ids(&st.pool).await? {
        spawn(st.clone(), id);
    }
    Ok(())
}

pub fn spawn(st: AppState, id: Uuid) {
    st.tasks.clone().job("recovery", run(st, id));
}

/// Runs a database call again after a short wait when it fails: a blip must not leave a
/// running recovery that nothing takes up again until the panel restarts.
async fn retried<T, F, Fut>(id: Uuid, what: &str, call: F) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, sqlx::Error>>,
{
    retry_n(id, what, DB_TRIES, DB_RETRY_WAIT, call).await
}

async fn retry_n<T, F, Fut>(
    id: Uuid,
    what: &str,
    tries: u32,
    wait: Duration,
    mut call: F,
) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, sqlx::Error>>,
{
    for n in 1..=tries {
        match call().await {
            Ok(v) => return Some(v),
            Err(e) => {
                tracing::error!("recovery {id}: {what} failed (try {n} of {tries}): {e}");
                tokio::time::sleep(wait.saturating_mul(n).min(DB_RETRY_CAP)).await;
            }
        }
    }
    None
}
async fn run(st: AppState, id: Uuid) {
    let Some(found) = retried(id, "the recovery was not read", || {
        recovery_store::get(&st.pool, id)
    })
    .await
    else {
        return;
    };
    let rec = match found {
        Some(r) if r.status == "running" => r,
        other => {
            tracing::error!("recovery {id} cannot run: {:?}", other.map(|r| r.status));
            return;
        }
    };
    let Some(steps) = retried(id, "the steps were not read", || {
        recovery_store::steps(&st.pool, id)
    })
    .await
    else {
        return;
    };
    let mut from = 0;
    while from < steps.len() {
        let app = steps[from].app_id;
        let to = steps[from..]
            .iter()
            .position(|s| s.app_id != app)
            .map_or(steps.len(), |p| from + p);
        run_app(&st, &rec, &steps[from..to]).await;
        from = to;
    }
    close(&st, &rec).await;
}

async fn close(st: &AppState, rec: &Recovery) {
    let Some(steps) = retried(rec.id, "the steps were not counted", || {
        recovery_store::steps(&st.pool, rec.id)
    })
    .await
    else {
        return;
    };
    // A step with no recorded end means a write failed: stay running, so the next start
    // fails that step and closes the run with the true counts.
    if steps
        .iter()
        .any(|s| s.status == "running" || s.status == "pending")
    {
        tracing::error!("recovery {} has steps without a recorded end", rec.id);
        return;
    }
    let ok = steps.iter().filter(|s| s.status == "ok").count();
    let failed = steps.iter().filter(|s| s.status == "failed").count();
    // Written until it lands: all steps are over, and an open recovery blocks new ones.
    let closed = retry_n(
        rec.id,
        "the recovery was not closed",
        u32::MAX,
        DB_RETRY_WAIT,
        || recovery_store::finish(&st.pool, rec.id),
    )
    .await;
    if closed != Some(true) {
        // Already closed by someone else: nothing to audit twice.
        tracing::error!("recovery {} was not closed by this run", rec.id);
        return;
    }
    audit(
        st,
        None,
        if rec.kind == "move" {
            actions::APP_MOVE_FINISH
        } else {
            actions::RECOVERY_FINISH
        },
        &format!("server:{}", rec.from_server_id),
        if failed == 0 {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({
            "recovery": rec.id, "to": rec.to_server_id, "steps_ok": ok, "steps_failed": failed,
        }),
    )
    .await;
}

#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
async fn run_app(st: &AppState, rec: &Recovery, steps: &[Step]) {
    let Some(app) = steps.first().map(|s| s.app_id) else {
        return;
    };
    let noted = |kind| {
        steps
            .iter()
            .find(|s| s.kind == kind && s.status == "ok")
            .and_then(|s| s.note.clone())
    };
    let mut container = noted(StepKind::Deploy);
    // A move: the container the app ran on the old server, noted by the Domains step.
    let mut old = noted(StepKind::Domains);
    let mut broken = steps.iter().any(|s| s.status == "failed");
    for s in steps.iter().filter(|s| s.status == "pending") {
        // Left running: the next start takes it up again.
        if st.tasks.stopping() {
            return;
        }
        if broken {
            break;
        }
        if !matches!(recovery_store::begin_step(&st.pool, s.id).await, Ok(true)) {
            tracing::error!("recovery {}: step {} could not start", rec.id, s.id);
            broken = true;
            break;
        }
        let res = exec(st, rec, s, container.as_deref(), old.as_deref()).await;
        let how = match &res {
            Ok(Done::Ok(note)) => Ended::Ok {
                note: note.as_deref(),
            },
            Ok(Done::Skipped(code)) => Ended::Skipped { code },
            Err(f) => Ended::Failed {
                code: f.code,
                detail: &f.detail,
            },
        };
        // The step already ran, so its result is written again until it sticks (the wait
        // is capped): a step left running would hold the recovery open and its apps
        // reserved until the panel restarts.
        let recorded = retry_n(
            rec.id,
            "the step result was not recorded",
            u32::MAX,
            DB_RETRY_WAIT,
            || recovery_store::end_step(&st.pool, s.id, &how),
        )
        .await;
        if recorded != Some(true) {
            tracing::error!("recovery {}: step {} could not be recorded", rec.id, s.id);
        }
        match res {
            Ok(Done::Ok(note)) if s.kind == StepKind::Deploy => container = note,
            Ok(Done::Ok(note)) if s.kind == StepKind::Domains => old = note,
            Ok(_) => {}
            Err(f) => {
                tracing::error!(
                    "recovery {}: {} of {} failed: {}: {}",
                    rec.id,
                    s.kind.as_str(),
                    s.app_name,
                    f.code,
                    f.detail
                );
                broken = true;
            }
        }
    }
    if broken {
        // Written until it lands, so no pending step keeps the app reserved.
        retry_n(
            rec.id,
            "the remaining steps were not skipped",
            u32::MAX,
            DB_RETRY_WAIT,
            || recovery_store::skip_pending(&st.pool, rec.id, app, "previous_failed"),
        )
        .await;
    }
    hold_unrestored(st, rec.id, app).await;
}

/// Written until it lands: a target left on would back up empty data over the good copies.
async fn hold_unrestored(st: &AppState, rec: Uuid, app: Uuid) {
    retry_n(
        rec,
        "backups of data not restored were not switched off",
        u32::MAX,
        DB_RETRY_WAIT,
        || recovery_store::hold_unrestored(&st.pool, rec, app),
    )
    .await;
}

async fn exec(
    st: &AppState,
    rec: &Recovery,
    s: &Step,
    container: Option<&str>,
    old: Option<&str>,
) -> Result<Done, Failed> {
    match s.kind {
        StepKind::Backup => backup_first(st, rec, s).await,
        StepKind::Move => move_app(st, rec, s).await,
        StepKind::Deploy => deploy_app(st, rec, s).await,
        StepKind::Restore => restore_data(st, rec, s).await,
        StepKind::Health => check_health(st, rec, s, container).await,
        StepKind::Domains if rec.kind == "move" => switch_move(st, rec, s, container).await,
        StepKind::Domains => switch_domains(st, rec, s, container).await,
        StepKind::Stop => stop_old(st, rec, old).await,
    }
}

/// The app and the new server, for every step after the move. A live move keeps the app
/// record on the old server until the routes switch, so the app may be on either.
async fn on_new_server(
    st: &AppState,
    rec: &Recovery,
    app: Uuid,
) -> Result<(apps::AppRecord, ServerRecord), Failed> {
    let app = apps::get_app(&st.pool, app)
        .await
        .map_err(|e| internal("the app could not be read", &e))?
        .ok_or_else(|| fail("no_app", "the app no longer exists"))?;
    let placed = app.server_id == rec.to_server_id
        || (rec.kind == "move" && app.server_id == rec.from_server_id);
    if !placed {
        return Err(fail("moved_elsewhere", "the app is not on the new server"));
    }
    let server = store::get_server(&st.pool, rec.to_server_id)
        .await
        .map_err(|e| internal("the server could not be read", &e))?
        .ok_or_else(|| fail("no_server", "the new server no longer exists"))?;
    Ok((app, server))
}

async fn move_app(st: &AppState, rec: &Recovery, s: &Step) -> Result<Done, Failed> {
    match recovery_store::move_app(
        &st.pool,
        s.app_id,
        rec.from_server_id,
        rec.to_server_id,
        BACKUP_HOLD_SECS,
    )
    .await
    {
        Ok(Moved::Yes | Moved::AlreadyThere) => Ok(Done::Ok(None)),
        Ok(Moved::No) => Err(fail(
            "moved_elsewhere",
            "the app is no longer on the lost server",
        )),
        Ok(Moved::Busy) => Err(fail(
            "deploy_busy",
            "a deploy of this app is still running on the lost server",
        )),
        Err(e) => Err(internal("the app could not be moved", &e)),
    }
}

async fn deploy_app(st: &AppState, rec: &Recovery, s: &Step) -> Result<Done, Failed> {
    let (app, server) = on_new_server(st, rec, s.app_id).await?;
    let is_db = database_store::is_database(&st.pool, app.id)
        .await
        .map_err(|e| internal("the database check failed", &e))?;
    if is_db {
        let container = databases::recreate(st, app.id, server)
            .await
            .map_err(|(code, detail)| fail(code, detail))?;
        return Ok(Done::Ok(Some(container)));
    }
    let digest = Digest::parse(&app.pinned_digest).map_err(|e| fail("internal", e))?;
    let key = format!("recovery-{}-{}", rec.id, app.id);
    let begun =
        apps::begin_recovery_deployment(&st.pool, app.id, digest.as_str(), &key, rec.requested_by)
            .await;
    let dep = match begun {
        Ok(Begin::Started(dep)) => {
            // A move deploys next to the running copy: the old container belongs to another
            // server and is stopped by the last step, never by this deploy.
            let mut seen = app.clone();
            seen.current_container = None;
            let job = Job {
                app: seen,
                server,
                dep,
                digest,
                actor: None,
                rollback_of: None,
            };
            deploy::run_job_held(st.clone(), job).await;
            dep
        }
        // Taken up again after a stop: look at what the earlier run left.
        Ok(Begin::Replay(dep)) => dep,
        Ok(Begin::Busy) => {
            return Err(fail("deploy_busy", "another deploy of this app is running"));
        }
        Ok(Begin::KeyReuse) => return Err(fail("deploy_failed", "the deploy key was used before")),
        Err(e) => return Err(internal("the deployment could not be started", &e)),
    };
    let rows = apps::list_deployments(&st.pool, app.id, 20)
        .await
        .map_err(|e| internal("the deployments could not be read", &e))?;
    let row = rows
        .iter()
        .find(|d| d.id == dep)
        .ok_or_else(|| fail("deploy_failed", "the deployment is missing"))?;
    if row.status != DeployStatus::Succeeded {
        return Err(fail(
            "deploy_failed",
            row.error_code.clone().unwrap_or_default(),
        ));
    }
    let container = AppName::parse(&app.name)
        .map_err(|e| fail("internal", e))?
        .container_for(dep);
    // The held deploy left it unpublished: no domain reaches it before the checks.
    Ok(Done::Ok(Some(container)))
}

async fn restore_data(st: &AppState, rec: &Recovery, s: &Step) -> Result<Done, Failed> {
    let Some(target_id) = s.target_id else {
        return Err(fail("internal", "the step has no target"));
    };
    // A move names no backup: it restores the one its first step just made.
    let backup_id = match s.backup_id {
        Some(b) => b,
        None if rec.kind == "move" => backups::latest_succeeded(&st.pool, target_id)
            .await
            .map_err(|e| internal("the backup could not be read", &e))?
            .map(|b| b.id)
            .ok_or_else(|| fail("backup_missing", "the move made no backup"))?,
        None => return Err(fail("internal", "the step has no backup")),
    };
    let (_, server) = on_new_server(st, rec, s.app_id).await?;
    let (target, _cfg, objects) = prepare(st, target_id).await?;
    let placed = target.server_id == rec.to_server_id
        || (rec.kind == "move" && target.server_id == rec.from_server_id);
    if target.app_id != s.app_id || !placed {
        return Err(fail(
            "moved_elsewhere",
            "the backup target is not on the new server",
        ));
    }
    let row = backups::get_backup(&st.pool, backup_id)
        .await
        .map_err(|e| internal("the backup could not be read", &e))?
        .filter(|b| b.target_id == target_id && b.status == "succeeded")
        .ok_or_else(|| fail("backup_missing", "the backup no longer exists"))?;
    let (Some(key), Some(size), Some(sha)) = (
        row.object_key.as_deref(),
        row.size_bytes.and_then(|n| u64::try_from(n).ok()),
        row.sha256.as_deref(),
    ) else {
        return Err(fail("backup_missing", "the backup record is incomplete"));
    };
    let ctx = backup_context(row.id);
    let spec = RestoreSpec {
        kind: target.kind,
        container: target.container.clone(),
        db_name: target.db_name.clone(),
        db_user: target.db_user.clone(),
        password_env: target.password_env.clone(),
        volume: target.volume.clone(),
        // Only databases are restored by a plan, so no app has to be stopped for a volume.
        app_container: None,
    };
    let res = job::run_restore(
        &st.docker(&server),
        &objects,
        &st.vault,
        &StoredBackup {
            key,
            size,
            sha256: sha,
            context: &ctx,
        },
        &spec,
    )
    .await;
    audit(
        st,
        None,
        actions::RESTORE_FINISH,
        &format!("backup-target:{target_id}"),
        if res.is_ok() {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({
            "recovery": rec.id, "backup": backup_id,
            "code": res.as_ref().err().map(|f| f.code),
        }),
    )
    .await;
    res.map(|()| Done::Ok(None))
}

/// The app answers its health check again, now that its data is back.
async fn check_health(
    st: &AppState,
    rec: &Recovery,
    s: &Step,
    container: Option<&str>,
) -> Result<Done, Failed> {
    let (app, server) = on_new_server(st, rec, s.app_id).await?;
    let container = container.ok_or_else(|| fail("internal", "no container to check"))?;
    let h = health_store::get(&st.pool, app.id)
        .await
        .map_err(|e| internal("the health settings could not be read", &e))?
        .ok_or_else(|| fail("internal", "the health settings are missing"))?;
    if !h.enabled {
        return Ok(Done::Skipped("check_off"));
    }
    let target = HealthTarget {
        port: app.internal_port,
        path: h.path,
        expect: h.expect,
    };
    let docker = st.docker(&server);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(h.timeout_secs.into());
    loop {
        let last = match docker.health(container, &target).await {
            Ok(Health::Healthy) => return Ok(Done::Ok(None)),
            Ok(Health::Gone) => return Err(fail("health_failed", "container exited")),
            Ok(Health::NotReady(why)) => why,
            // A flaky connection is not proof the app is down: keep polling until the deadline.
            Err(e) => e.to_string(),
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(fail("health_failed", last));
        }
        tokio::time::sleep(HEALTH_POLL).await;
    }
}

/// The last step: the proxy of the new server starts routing the app's domains to it.
/// The panel does not touch DNS: the owner points the records at the new server.
async fn switch_domains(
    st: &AppState,
    rec: &Recovery,
    s: &Step,
    container: Option<&str>,
) -> Result<Done, Failed> {
    let (app, server) = on_new_server(st, rec, s.app_id).await?;
    let container = container.ok_or_else(|| fail("internal", "no container to route to"))?;
    let resource = format!("app:{}", app.id);
    let applied =
        deploy::apply_routes_recorded(st, &st.docker(&server), app.id, server.id, container).await;
    let (outcome, result) = match &applied {
        Ok(a) => (Outcome::Success, a.clone()),
        Err((label, _)) => (Outcome::Failure, (*label).to_owned()),
    };
    audit(
        st,
        None,
        actions::PROXY_APPLY,
        &resource,
        outcome,
        serde_json::json!({ "recovery": rec.id, "result": result }),
    )
    .await;
    let applied = applied.map_err(|(_, why)| fail("proxy_failed", why))?;
    if applied == deploy::NO_ROUTES {
        return Ok(Done::Skipped("no_domains"));
    }
    Ok(Done::Ok(None))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
}

/// A move, first step: a fresh backup of one target on the old server, so the copy is current.
/// Waits for the backup worker, which runs it like any "back up now".
async fn backup_first(st: &AppState, rec: &Recovery, s: &Step) -> Result<Done, Failed> {
    let target = s
        .target_id
        .ok_or_else(|| fail("internal", "the step has no target"))?;
    let since = now_ms();
    // False means a backup of this target is already waiting or running: that one counts.
    backups::enqueue_backup_now(&st.pool, target, rec.requested_by)
        .await
        .map_err(|e| internal("the backup could not be queued", &e))?;
    // No time limit of its own: the backup has one (the dump), and may wait its turn first.
    loop {
        tokio::time::sleep(BACKUP_POLL).await;
        // Read before the outcome: a backup that ends between the two reads is then seen.
        let active = recovery_store::backup_active(&st.pool, target).await;
        match (
            recovery_store::backup_outcome(&st.pool, target, since).await,
            active,
        ) {
            (Ok(Some(Ok(()))), _) => return Ok(Done::Ok(None)),
            (Ok(Some(Err(code))), _) => return Err(fail("backup_failed", code)),
            (Ok(None), Ok(false)) => {
                return Err(fail("backup_failed", "the backup is gone without a result"));
            }
            (Ok(None), Ok(true)) => {}
            (Err(e), _) | (_, Err(e)) => {
                tracing::error!("recovery {}: backup state not read: {e}", rec.id);
            }
        }
    }
}

/// A move, Domains step: the record flips to the new server, then the new server's proxy
/// routes the domains. If the proxy fails the record flips back, so the app stays where it
/// was. The answer's note is the container the app ran on the old server.
async fn switch_move(
    st: &AppState,
    rec: &Recovery,
    s: &Step,
    container: Option<&str>,
) -> Result<Done, Failed> {
    let (app, server) = on_new_server(st, rec, s.app_id).await?;
    let container = container.ok_or_else(|| fail("internal", "no container to route to"))?;
    let (from, to) = (rec.from_server_id, rec.to_server_id);
    // No other change of the old server's routes may rebuild them from the record while the
    // app is recorded on the new server, or a put-back would not bring its routes back.
    let _old_routes = st.proxy_locks.lock(from).await;
    // Taken up again after the flip: the container now recorded is the new one.
    let old = (app.server_id == from)
        .then(|| app.current_container.clone())
        .flatten();
    // Held while the routes switch, so no backup of data that was not copied starts before
    // `hold_unrestored` below switches it off.
    let hold = SWITCH_HOLD_SECS;
    match recovery_store::switch_server(&st.pool, app.id, from, to, Some(container), hold).await {
        Ok(Moved::Yes | Moved::AlreadyThere) => {}
        Ok(Moved::No) => return Err(fail("moved_elsewhere", "the app is not on the old server")),
        Ok(Moved::Busy) => return Err(fail("deploy_busy", "a deploy of this app is running")),
        Err(e) => return Err(internal("the app could not be moved", &e)),
    }
    let applied =
        deploy::apply_routes_recorded(st, &st.docker(&server), app.id, server.id, container).await;
    let (outcome, result) = match &applied {
        Ok(a) => (Outcome::Success, a.clone()),
        Err((label, _)) => (Outcome::Failure, (*label).to_owned()),
    };
    audit(
        st,
        None,
        actions::PROXY_APPLY,
        &format!("app:{}", app.id),
        outcome,
        serde_json::json!({ "move": rec.id, "result": result }),
    )
    .await;
    if let Err((_, why)) = applied {
        // Put back with retries: a record left on the new server would strand the app.
        let back = retried(rec.id, "the app was not put back", || {
            recovery_store::switch_server(&st.pool, app.id, to, from, old.as_deref(), 0)
        })
        .await;
        if back != Some(Moved::Yes) {
            tracing::error!("move {}: the app could not be put back: {back:?}", rec.id);
            return Err(fail(
                "internal",
                format!(
                    "{why}; the app is still recorded on the new server and must be moved back by hand"
                ),
            ));
        }
        return Err(fail("proxy_failed", why));
    }
    hold_unrestored(st, rec.id, app.id).await;
    Ok(Done::Ok(old))
}

/// A move, last step: the old copy is stopped. It is not removed: the owner removes it.
async fn stop_old(st: &AppState, rec: &Recovery, old: Option<&str>) -> Result<Done, Failed> {
    let Some(old) = old else {
        return Ok(Done::Skipped("no_container"));
    };
    let from = server_of(st, rec.from_server_id).await?;
    st.docker(&from)
        .stop(old)
        .await
        .map_err(|e| fail("stop_failed", e.to_string()))?;
    Ok(Done::Ok(None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn retry_n_keeps_going_until_the_write_lands() {
        let calls = AtomicU32::new(0);
        let out = retry_n(
            Uuid::nil(),
            "t",
            u32::MAX,
            Duration::from_millis(1),
            || async {
                if calls.fetch_add(1, Ordering::SeqCst) < 7 {
                    Err(sqlx::Error::PoolTimedOut)
                } else {
                    Ok(true)
                }
            },
        )
        .await;
        assert_eq!(out, Some(true));
        assert_eq!(calls.load(Ordering::SeqCst), 8);
    }
}
