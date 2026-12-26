//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool};
use qalaa_core::apps;
use qalaa_core::backup::records::{self as backups, TargetInput, validate_target};
use qalaa_core::recovery::store::{self as recovery_store, Ended, Moved, ServerRef};
use qalaa_core::recovery::{self, Data, StepKind};
use qalaa_core::store::{self, ServerRecord};
use sqlx::PgPool;
use uuid::Uuid;

/// One recovery may run at a time, so these tests share the table and run one by one.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn clean_pool() -> PgPool {
    let pool = pool().await;
    sqlx::query("DELETE FROM recoveries")
        .execute(&pool)
        .await
        .unwrap();
    pool
}

async fn other_server(pool: &PgPool) -> Uuid {
    let name = format!("new-{}", Uuid::new_v4().simple());
    let rec = ServerRecord {
        id: Uuid::nil(),
        name: name.clone(),
        host: "203.0.113.8".into(),
        port: 22,
        ssh_user: "deploy".into(),
        ssh_key_path: "/k".into(),
        host_key_fingerprint: "SHA256:test".into(),
    };
    assert!(store::add_server(pool, &rec).await.unwrap());
    store::list_server_records(pool)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == name)
        .unwrap()
        .id
}

/// A succeeded backup finished `at` unix seconds, with everything a restore needs.
async fn backup_at(pool: &PgPool, target: Uuid, at: i64, complete: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO backups (id, target_id, status, trigger, object_key, size_bytes, sha256,
                              created_at, finished_at)
         VALUES ($1, $2, 'succeeded', 'schedule', $3, 10, $4,
                 to_timestamp($5::double precision), to_timestamp($5::double precision))",
    )
    .bind(id)
    .bind(target)
    .bind(complete.then_some("backups/x.qbk"))
    .bind(complete.then(|| "c".repeat(64)))
    .bind(at as f64)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn new_target(pool: &PgPool, app: Uuid, server: Uuid, kind: &str) -> Uuid {
    let t = validate_target(&TargetInput {
        app_id: app,
        server_id: server,
        name: format!("t-{kind}"),
        kind: kind.into(),
        container: "app-db".into(),
        db_name: "app".into(),
        db_user: "postgres".into(),
        volume: "app-data".into(),
        frequency: "daily".into(),
        hour: "3".into(),
        minute: "0".into(),
        retention: "5".into(),
        drill_every_days: "7".into(),
        drill_image: "postgres:16-alpine".into(),
        ..TargetInput::default()
    })
    .unwrap();
    assert!(
        backups::create_target(pool, &t, 1_800_000_000)
            .await
            .unwrap()
    );
    t.id
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_plan_reads_the_stored_backups_and_picks_the_one_at_the_point() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let pg = new_target(&pool, app, server, "postgres").await;
    let vol = new_target(&pool, app, server, "volume").await;
    backup_at(&pool, pg, 1_000, true).await;
    let wanted = backup_at(&pool, pg, 2_000, true).await;
    backup_at(&pool, pg, 3_000, true).await;
    // Not restorable: no object, and a failed one.
    backup_at(&pool, pg, 2_500, false).await;
    sqlx::query(
        "INSERT INTO backups (id, target_id, status, trigger, finished_at)
         VALUES ($1, $2, 'failed', 'schedule', to_timestamp(2400))",
    )
    .bind(Uuid::new_v4())
    .bind(pg)
    .execute(&pool)
    .await
    .unwrap();

    let inputs = recovery_store::plan_inputs(&pool, server).await.unwrap();
    assert_eq!(inputs.len(), 1);
    let plan = recovery::build_plan(inputs, 2_600);
    let data = &plan[0].data;
    assert_eq!(data.len(), 2);
    let pg_item = data.iter().find(|d| d.target == pg).unwrap();
    assert_eq!(
        pg_item.data,
        Data::Restore {
            backup: wanted,
            backup_at: 2_000
        }
    );
    let vol_item = data.iter().find(|d| d.target == vol).unwrap();
    assert_eq!(
        vol_item.data,
        Data::Unsupported,
        "a volume is listed, but never restored"
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, read in order"
)]
async fn a_recovery_is_one_at_a_time_and_its_steps_are_recorded() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let (app, lost) = new_app(&pool, &[]).await;
    let new = other_server(&pool).await;
    let target = new_target(&pool, app, lost, "postgres").await;
    backup_at(&pool, target, 1_000, true).await;
    let plan = recovery::build_plan(
        recovery_store::plan_inputs(&pool, lost).await.unwrap(),
        5_000,
    );
    let seeds = recovery::seeds(&plan);
    let (from, to) = (
        ServerRef {
            id: lost,
            name: "lost",
        },
        ServerRef {
            id: new,
            name: "new",
        },
    );
    let user = Uuid::new_v4();

    let run = recovery_store::start(&pool, &from, &to, 5_000, user, &seeds)
        .await
        .unwrap()
        .expect("started");
    assert!(
        recovery_store::start(&pool, &from, &to, 5_000, user, &seeds)
            .await
            .unwrap()
            .is_none(),
        "a second recovery waits for the first"
    );
    assert_eq!(recovery_store::running_ids(&pool).await.unwrap(), [run]);
    let steps = recovery_store::steps(&pool, run).await.unwrap();
    let kinds: Vec<StepKind> = steps.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        [
            StepKind::Move,
            StepKind::Deploy,
            StepKind::Restore,
            StepKind::Health,
            StepKind::Domains
        ]
    );
    assert!(steps.iter().all(|s| s.status == "pending"));
    assert!(steps[2].backup_id.is_some());

    // Nobody else deploys the app while the recovery has steps for it, and the app is not
    // moved from under a deployment that is still running on the lost server.
    assert!(recovery_store::app_reserved(&pool, app).await.unwrap());
    let digest = format!("sha256:{}", "a".repeat(64));
    assert!(matches!(
        apps::begin_deployment(&pool, app, &digest, "key-other-01", user)
            .await
            .unwrap(),
        apps::Begin::Busy
    ));
    let apps::Begin::Started(dep) =
        apps::begin_recovery_deployment(&pool, app, &digest, "key-recov-01", user)
            .await
            .unwrap()
    else {
        panic!("the recovery's own deploy is not held back");
    };
    assert_eq!(
        recovery_store::move_app(&pool, app, lost, new, 3600)
            .await
            .unwrap(),
        Moved::Busy
    );
    sqlx::query("UPDATE deployments SET status = 'failed' WHERE id = $1")
        .bind(dep)
        .execute(&pool)
        .await
        .unwrap();

    // The app and its backup target move together, and a repeat is recognised.
    assert_eq!(
        recovery_store::move_app(&pool, app, lost, new, 3600)
            .await
            .unwrap(),
        Moved::Yes
    );
    assert_eq!(
        recovery_store::move_app(&pool, app, lost, new, 3600)
            .await
            .unwrap(),
        Moved::AlreadyThere
    );
    assert_eq!(
        recovery_store::move_app(&pool, app, Uuid::new_v4(), Uuid::new_v4(), 3600)
            .await
            .unwrap(),
        Moved::No
    );
    let moved = backups::get_target(&pool, target).await.unwrap().unwrap();
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    assert_eq!(moved.server_id, new);
    assert!(
        moved.next_run_at >= now + 3000,
        "scheduled backups wait until the data is restored"
    );

    // A step is recorded once, and a stop fails the one left running.
    let s = &steps[0];
    assert!(recovery_store::begin_step(&pool, s.id).await.unwrap());
    assert!(!recovery_store::begin_step(&pool, s.id).await.unwrap());
    let ok = Ended::Ok { note: Some("c-1") };
    assert!(recovery_store::end_step(&pool, s.id, &ok).await.unwrap());
    assert!(!recovery_store::end_step(&pool, s.id, &ok).await.unwrap());
    assert!(
        recovery_store::begin_step(&pool, steps[1].id)
            .await
            .unwrap()
    );
    assert_eq!(recovery_store::fail_interrupted(&pool).await.unwrap(), 1);
    let after = recovery_store::steps(&pool, run).await.unwrap();
    assert_eq!(after[0].status, "ok");
    assert_eq!(after[0].note.as_deref(), Some("c-1"));
    assert_eq!(after[1].status, "failed");
    assert_eq!(after[1].error_code.as_deref(), Some("interrupted"));

    // What is left of that app is skipped, and the run closes.
    assert_eq!(
        recovery_store::skip_pending(&pool, run, app, "previous_failed")
            .await
            .unwrap(),
        3
    );
    let end = recovery_store::steps(&pool, run).await.unwrap();
    assert!(end[2..].iter().all(|s| s.status == "skipped"));
    assert!(recovery_store::finish(&pool, run).await.unwrap());
    assert!(!recovery_store::finish(&pool, run).await.unwrap());
    assert!(recovery_store::running_ids(&pool).await.unwrap().is_empty());
    let done = recovery_store::get(&pool, run).await.unwrap().unwrap();
    assert_eq!((done.status.as_str(), done.point), ("finished", 5_000));
    assert_eq!(
        recovery_store::list_for_server(&pool, lost, 5)
            .await
            .unwrap()
            .len(),
        1
    );
    // A new recovery may start once the first one is closed.
    assert!(
        recovery_store::start(&pool, &from, &to, 5_000, user, &seeds)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, read in order"
)]
async fn a_move_runs_on_the_same_checklist_and_flips_the_app_with_its_container() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let (app, old) = new_app(&pool, &[]).await;
    let new = other_server(&pool).await;
    let target = new_target(&pool, app, old, "postgres").await;

    let inputs = recovery_store::plan_inputs(&pool, old).await.unwrap();
    let mine: Vec<_> = inputs.into_iter().filter(|a| a.app == app).collect();
    let plan = recovery::build_plan(mine, 5_000);
    let seeds = recovery::move_seeds(&plan[0]);
    let run = recovery_store::start_kind(
        &pool,
        &ServerRef {
            id: old,
            name: "old",
        },
        &ServerRef {
            id: new,
            name: "new",
        },
        5_000,
        Uuid::new_v4(),
        &seeds,
        "move",
    )
    .await
    .unwrap()
    .expect("started");
    let rec = recovery_store::get(&pool, run).await.unwrap().unwrap();
    assert_eq!(rec.kind, "move");
    let kinds: Vec<StepKind> = recovery_store::steps(&pool, run)
        .await
        .unwrap()
        .iter()
        .map(|s| s.kind)
        .collect();
    assert_eq!(
        kinds,
        [
            StepKind::Backup,
            StepKind::Deploy,
            StepKind::Restore,
            StepKind::Health,
            StepKind::Domains,
            StepKind::Stop
        ]
    );
    assert!(recovery_store::app_reserved(&pool, app).await.unwrap());

    // The record and the container change together, and a failed switch puts them back.
    assert_eq!(
        recovery_store::switch_server(&pool, app, old, new, Some("qalaa-web-2"), 0)
            .await
            .unwrap(),
        Moved::Yes
    );
    let moved = apps::get_app(&pool, app).await.unwrap().unwrap();
    assert_eq!(moved.server_id, new);
    assert_eq!(moved.current_container.as_deref(), Some("qalaa-web-2"));
    assert_eq!(
        recovery_store::switch_server(&pool, app, new, old, Some("qalaa-web-1"), 0)
            .await
            .unwrap(),
        Moved::Yes
    );
    let back = apps::get_app(&pool, app).await.unwrap().unwrap();
    assert_eq!(back.server_id, old);
    assert_eq!(back.current_container.as_deref(), Some("qalaa-web-1"));

    // A move waits as long as its backup is queued or running.
    assert!(!recovery_store::backup_active(&pool, target).await.unwrap());
    assert!(
        backups::enqueue_backup_now(&pool, target, Uuid::new_v4())
            .await
            .unwrap()
    );
    assert!(recovery_store::backup_active(&pool, target).await.unwrap());
    sqlx::query("DELETE FROM backups WHERE target_id = $1")
        .bind(target)
        .execute(&pool)
        .await
        .unwrap();

    // The fresh backup is the first one that ended at or after the step began.
    assert!(
        recovery_store::backup_outcome(&pool, target, 4_000_000)
            .await
            .unwrap()
            .is_none()
    );
    backup_at(&pool, target, 4_500, true).await;
    assert_eq!(
        recovery_store::backup_outcome(&pool, target, 4_000_000)
            .await
            .unwrap(),
        Some(Ok(()))
    );
    assert!(
        recovery_store::backup_outcome(&pool, target, 5_000_000)
            .await
            .unwrap()
            .is_none(),
        "an older backup does not count"
    );
    sqlx::query(
        "INSERT INTO backups (id, target_id, status, trigger, error_code, finished_at)
         VALUES ($1, $2, 'failed', 'manual', 'upload_failed', to_timestamp(6000))",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        recovery_store::backup_outcome(&pool, target, 5_000_000)
            .await
            .unwrap(),
        Some(Err("upload_failed".to_owned()))
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_moved_volume_target_is_switched_off_and_a_restored_database_is_not() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let (app, old) = new_app(&pool, &[]).await;
    let new = other_server(&pool).await;
    let pg = new_target(&pool, app, old, "postgres").await;
    let vol = new_target(&pool, app, old, "volume").await;

    let mine: Vec<_> = recovery_store::plan_inputs(&pool, old)
        .await
        .unwrap()
        .into_iter()
        .filter(|a| a.app == app)
        .collect();
    let seeds = recovery::move_seeds(&recovery::build_plan(mine, 5_000)[0]);
    let from = ServerRef {
        id: old,
        name: "old",
    };
    let to = ServerRef {
        id: new,
        name: "new",
    };
    let run = recovery_store::start_kind(&pool, &from, &to, 5_000, Uuid::new_v4(), &seeds, "move")
        .await
        .unwrap()
        .expect("started");
    for s in recovery_store::steps(&pool, run).await.unwrap() {
        if s.kind == StepKind::Restore && s.target_id == Some(pg) {
            assert!(recovery_store::begin_step(&pool, s.id).await.unwrap());
            recovery_store::end_step(&pool, s.id, &Ended::Ok { note: None })
                .await
                .unwrap();
        }
    }
    let enabled = |id| {
        let pool = pool.clone();
        async move {
            backups::get_target(&pool, id)
                .await
                .unwrap()
                .unwrap()
                .enabled
        }
    };

    // A move that never switched leaves the targets of the old server running.
    assert_eq!(
        recovery_store::hold_unrestored(&pool, run, app)
            .await
            .unwrap(),
        0
    );
    assert!(enabled(vol).await);

    recovery_store::switch_server(&pool, app, old, new, Some("qalaa-web-2"), 0)
        .await
        .unwrap();
    assert_eq!(
        recovery_store::hold_unrestored(&pool, run, app)
            .await
            .unwrap(),
        1
    );
    assert!(!enabled(vol).await, "the volume was not copied");
    assert!(enabled(pg).await, "the database was restored");
    let held = recovery_store::held_targets(&pool, run).await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].1, "app-data");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_plan_lists_a_volume_that_no_target_covers() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let volume = format!("qalaa-{}-uploads", app.simple());
    sqlx::query(
        "INSERT INTO app_volumes (volume, app_id, name, mount_path)
         VALUES ($1, $2, 'uploads', '/uploads')",
    )
    .bind(&volume)
    .bind(app)
    .execute(&pool)
    .await
    .unwrap();
    let inputs = recovery_store::plan_inputs(&pool, server).await.unwrap();
    assert_eq!(inputs[0].volumes, [volume.as_str()]);
}
