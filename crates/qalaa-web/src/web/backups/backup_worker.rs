//! The backup scheduler and workers. Once a minute (or when woken by a button) it queues
//! what is due, then runs queued backups and drills on the servers. Everything that must
//! happen once is claimed in Postgres: a due target is claimed under a row lock, a queued
//! job with `UPDATE ... WHERE status = 'due' ... SKIP LOCKED`, and a target never has two
//! jobs at once (unique index). Qalaa runs as one instance, so the tick lives in-process.

use qalaa_core::clock::now_secs;
use std::sync::Arc;
use std::time::Duration;

use qalaa_core::audit::Outcome;
use qalaa_core::backup::job::{self, BackupRequest, Failed, StoredBackup};
use qalaa_core::backup::records::{
    self as backups, BackupDone, BackupRow, DrillRow, StorageConfig, Target, backup_context,
    backup_object_key,
};
use qalaa_core::backup::spec::{DrillSpec, DumpSpec};
use qalaa_core::backup::store::ObjectStore;
use qalaa_core::store;
use uuid::Uuid;

use crate::web::actions;
use crate::web::backups::audit_export;
use crate::web::backups::s3::S3Store;
use crate::web::common::audit;
use crate::web::monitoring::alerts::{self, FailureAlert, Kind};
use crate::web::state::AppState;

const TICK: Duration = Duration::from_secs(60);
/// Backups and drills that run at once, across targets.
const SLOTS: usize = 2;
const DAY: i64 = 86_400;

/// Marks jobs a stopped panel left running as failed, then starts the worker.
pub async fn start(st: AppState) -> Result<(), sqlx::Error> {
    let cut_off = backups::running_restores(&st.pool).await?;
    let stale = backups::fail_interrupted(&st.pool).await?;
    if stale > 0 {
        tracing::warn!(
            "{stale} backup job(s) were interrupted by the last stop and are marked failed"
        );
    }
    for (target, safety) in cut_off {
        if let Some(t) = backups::get_target(&st.pool, target).await? {
            let why = "the panel stopped during the restore";
            crate::web::backups::restore::alert_failed(&st, &t, safety, "interrupted", why).await;
        }
    }
    let slots = Arc::new(tokio::sync::Semaphore::new(SLOTS));
    st.tasks
        .clone()
        .worker("backups", move || worker(st.clone(), slots.clone()));
    Ok(())
}

async fn worker(st: AppState, slots: Arc<tokio::sync::Semaphore>) {
    loop {
        tick(&st, &slots).await;
        tokio::select! {
            () = st.wake.backup.notified() => {}
            () = tokio::time::sleep(TICK) => {}
        }
    }
}

#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
async fn tick(st: &AppState, slots: &Arc<tokio::sync::Semaphore>) {
    if st.tasks.stopping() {
        return;
    }
    let now = now_secs();
    match backups::enqueue_due_backups(&st.pool, now).await {
        Ok(n) if n > 0 => tracing::info!("{n} backup(s) queued"),
        Ok(_) => {}
        Err(e) => tracing::error!("queueing due backups failed: {e}"),
    }
    match backups::enqueue_due_drills(&st.pool, now).await {
        Ok(n) if n > 0 => tracing::info!("{n} restore drill(s) queued"),
        Ok(_) => {}
        Err(e) => tracing::error!("queueing due drills failed: {e}"),
    }
    {
        let st = st.clone();
        st.tasks.clone().job("audit export", async move {
            audit_export::run(&st, false).await
        });
    }
    loop {
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            return;
        };
        match backups::claim_next_backup(&st.pool).await {
            Ok(Some(row)) => {
                let st = st.clone();
                st.tasks.clone().job("backup", async move {
                    run_backup(&st, row).await;
                    drop(permit);
                    st.wake.backup.notify_one();
                });
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!("claiming a backup failed: {e}");
                return;
            }
        }
        match backups::claim_next_drill(&st.pool).await {
            Ok(Some(row)) => {
                let st = st.clone();
                st.tasks.clone().job("restore drill", async move {
                    run_drill(&st, row).await;
                    drop(permit);
                    st.wake.backup.notify_one();
                });
            }
            Ok(None) => return,
            Err(e) => {
                tracing::error!("claiming a drill failed: {e}");
                return;
            }
        }
    }
}

pub(in crate::web) fn dump_spec(t: &Target) -> DumpSpec {
    DumpSpec {
        kind: t.kind,
        container: t.container.clone(),
        db_name: t.db_name.clone(),
        db_user: t.db_user.clone(),
        password_env: t.password_env.clone(),
        volume: t.volume.clone(),
        pause_container: t.pause_app.then(|| t.app_container.clone()).flatten(),
    }
}

/// Why a job could not even start. Recorded on the job like any other failure.
pub(in crate::web) async fn prepare(
    st: &AppState,
    target_id: Uuid,
) -> Result<(Target, StorageConfig, S3Store), Failed> {
    let refused = |code: &'static str, detail: &str| Failed {
        code,
        detail: detail.to_owned(),
    };
    let target = backups::get_target(&st.pool, target_id)
        .await
        .map_err(|e| {
            tracing::error!("backup target {target_id} not read: {e}");
            refused("invalid_config", "the target could not be read")
        })?
        .ok_or_else(|| refused("invalid_config", "the target no longer exists"))?;
    let cfg = backups::load_storage(&st.pool, &st.vault)
        .await
        .map_err(|e| {
            tracing::error!("backup storage not read: {e}");
            refused("no_storage", "the storage settings could not be read")
        })?
        .ok_or_else(|| refused("no_storage", "no backup storage is configured"))?;
    let store = S3Store::connect(&cfg)
        .await
        .map_err(|e| refused("upload_failed", &e.to_string()))?;
    Ok((target, cfg, store))
}

pub(in crate::web) async fn server_of(
    st: &AppState,
    id: Uuid,
) -> Result<store::ServerRecord, Failed> {
    store::get_server(&st.pool, id)
        .await
        .map_err(|e| {
            tracing::error!("backup server {id} not read: {e}");
            Failed {
                code: "no_server",
                detail: "the server could not be read".into(),
            }
        })?
        .ok_or(Failed {
            code: "no_server",
            detail: "the server no longer exists".into(),
        })
}

pub(in crate::web) async fn run_backup(st: &AppState, row: BackupRow) {
    let resource = format!("backup-target:{}", row.target_id);
    let outcome = backup_once(st, &row).await;
    let (ok, code, size) = match &outcome {
        Ok((_, up)) => (true, None, Some(up.size)),
        Err(f) => (false, Some(f.code), None),
    };
    let recorded = match &outcome {
        Ok((key, up)) => {
            backups::finish_backup(
                &st.pool,
                row.id,
                Ok(BackupDone {
                    key,
                    size: up.size,
                    sha256: &up.sha256,
                }),
            )
            .await
        }
        Err(f) => backups::finish_backup(&st.pool, row.id, Err((f.code, &f.detail))).await,
    };
    match recorded {
        Ok(true) => {}
        other => tracing::error!(backup = %row.id, result = ?other, "backup could not be recorded"),
    }
    audit(
        st,
        None,
        actions::BACKUP_FINISH,
        &resource,
        if ok {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({ "backup": row.id, "code": code, "size": size }),
    )
    .await;
    match outcome {
        Ok(_) => enforce_retention(st, &row).await,
        Err(f) => {
            tracing::error!(backup = %row.id, code = f.code, detail = %f.detail, "backup failed");
            alerts::spawn_failure(
                st,
                FailureAlert {
                    kind: Kind::BackupFailed,
                    app_id: row.target_id,
                    app: format!("{} / {}", row.app_name, row.target_name),
                    server: "-".to_owned(),
                    digest: "-".to_owned(),
                    code: f.code.to_owned(),
                    error: f.detail,
                },
                Vec::new(),
            );
        }
    }
}

pub(in crate::web) async fn backup_once(
    st: &AppState,
    row: &BackupRow,
) -> Result<(String, qalaa_core::backup::store::Uploaded), Failed> {
    let (target, cfg, store) = prepare(st, row.target_id).await?;
    let server = server_of(st, target.server_id).await?;
    // Never fall back to copying a live volume when the setting asked for a paused one.
    if target.pause_app && target.app_container.is_none() {
        return Err(Failed {
            code: "invalid_config",
            detail: "the app has no container to pause".into(),
        });
    }
    let now = now_secs();
    let key = backup_object_key(target.id, row.id, now);
    let spec = dump_spec(&target);
    let ctx = backup_context(row.id);
    let retain_until = cfg.view.object_lock_days.map(|d| now + i64::from(d) * DAY);
    let up = job::run_backup(
        &st.docker(&server),
        &store,
        &st.vault,
        &BackupRequest {
            spec: &spec,
            key: &key,
            context: &ctx,
            retain_until,
        },
    )
    .await?;
    Ok((key, up))
}

/// Runs only after a new backup succeeded, so a failing run never shrinks the history.
#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
async fn enforce_retention(st: &AppState, row: &BackupRow) {
    let Ok(Some(target)) = backups::get_target(&st.pool, row.target_id)
        .await
        .inspect_err(|e| tracing::error!("retention: target not read: {e}"))
    else {
        return;
    };
    let victims = match backups::retention_candidates(&st.pool, target.id, target.retention).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("retention: candidates not read: {e}");
            return;
        }
    };
    if victims.is_empty() {
        return;
    }
    let store = match backups::load_storage(&st.pool, &st.vault).await {
        Ok(Some(cfg)) => S3Store::connect(&cfg).await,
        _ => return,
    };
    let store = match store {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("retention: store not reachable: {e}");
            return;
        }
    };
    let (mut removed, mut kept_failed) = (0u32, 0u32);
    for (id, key) in victims {
        if let Some(key) = key
            && let Err(e) = store.delete(&key).await
        {
            // An object under Object Lock cannot be deleted yet. The row stays, and the
            // next successful backup tries again.
            tracing::warn!("retention: {key} not deleted: {e}");
            kept_failed += 1;
            continue;
        }
        match backups::delete_backup_row(&st.pool, id).await {
            Ok(()) => removed += 1,
            Err(e) => tracing::error!("retention: row {id} not removed: {e}"),
        }
    }
    audit(
        st,
        None,
        actions::BACKUP_PRUNE,
        &format!("backup-target:{}", target.id),
        if kept_failed == 0 {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({ "removed": removed, "not_deleted": kept_failed }),
    )
    .await;
}

pub(in crate::web) async fn run_drill(st: &AppState, row: DrillRow) {
    let resource = format!("backup-target:{}", row.target_id);
    let (backup_id, outcome) = drill_once(st, &row).await;
    let (ok, code, rows) = match &outcome {
        Ok(n) => (true, None, Some(*n)),
        Err(f) => (false, Some(f.code), None),
    };
    let recorded = match &outcome {
        Ok(n) => backups::finish_drill(&st.pool, row.id, backup_id, Ok(*n)).await,
        Err(f) => {
            backups::finish_drill(&st.pool, row.id, backup_id, Err((f.code, &f.detail))).await
        }
    };
    match recorded {
        Ok(true) => {}
        other => tracing::error!(drill = %row.id, result = ?other, "drill could not be recorded"),
    }
    audit(
        st,
        None,
        actions::DRILL_FINISH,
        &resource,
        if ok {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({ "drill": row.id, "backup": backup_id, "code": code, "rows": rows }),
    )
    .await;
    if let Err(f) = outcome {
        tracing::error!(drill = %row.id, code = f.code, detail = %f.detail, "drill failed");
        alerts::spawn_failure(
            st,
            FailureAlert {
                kind: Kind::DrillFailed,
                app_id: row.target_id,
                app: format!("{} / {}", row.app_name, row.target_name),
                server: "-".to_owned(),
                digest: "-".to_owned(),
                code: f.code.to_owned(),
                error: f.detail,
            },
            Vec::new(),
        );
    }
}

async fn drill_once(st: &AppState, row: &DrillRow) -> (Option<Uuid>, Result<i64, Failed>) {
    let refused = |code: &'static str, detail: &str| Failed {
        code,
        detail: detail.to_owned(),
    };
    let (target, _cfg, store) = match prepare(st, row.target_id).await {
        Ok(p) => p,
        Err(f) => return (None, Err(f)),
    };
    let server = match server_of(st, target.drill_server_id.unwrap_or(target.server_id)).await {
        Ok(s) => s,
        Err(f) => return (None, Err(f)),
    };
    let backup = match backups::latest_succeeded(&st.pool, target.id).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            return (
                None,
                Err(refused(
                    "no_backup",
                    "there is no successful backup to restore",
                )),
            );
        }
        Err(e) => {
            tracing::error!("drill: latest backup not read: {e}");
            return (
                None,
                Err(refused("no_backup", "the latest backup could not be read")),
            );
        }
    };
    let (Some(key), Some(size), Some(sha)) = (
        backup.object_key.as_deref(),
        backup.size_bytes.and_then(|s| u64::try_from(s).ok()),
        backup.sha256.as_deref(),
    ) else {
        return (
            Some(backup.id),
            Err(refused("invalid_config", "the backup record is incomplete")),
        );
    };
    let spec = DrillSpec {
        kind: target.kind,
        run_id: row.id.simple().to_string()[..12].to_owned(),
        // MySQL targets saved before they had drills hold the PostgreSQL default.
        image: if target.kind == qalaa_core::backup::spec::Kind::Mysql
            && target.drill_image.starts_with("postgres:")
        {
            qalaa_core::backup::spec::Kind::Mysql
                .drill_image()
                .to_owned()
        } else {
            target.drill_image.clone()
        },
        table: target.drill_table.clone(),
    };
    let ctx = backup_context(backup.id);
    let result = job::run_drill(
        &st.docker(&server),
        &store,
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
    (Some(backup.id), result)
}
