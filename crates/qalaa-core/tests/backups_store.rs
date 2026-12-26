//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool};
use qalaa_core::apps;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::backup::records::{
    self as backups, BackupDone, NewExport, NewStorage, TargetInput, validate_target,
};
use qalaa_core::forget_store;
use sqlx::PgPool;
use uuid::Uuid;

/// The tests share one database and one job queue, so they run one at a time.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Starts from an empty set of targets, which removes their backups and drills too.
async fn clean_pool() -> PgPool {
    let pool = pool().await;
    sqlx::query("DELETE FROM kept_backups")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM backup_targets")
        .execute(&pool)
        .await
        .unwrap();
    pool
}

fn random_vault() -> SecretBox {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).unwrap();
    SecretBox::from_key_bytes(&k).unwrap()
}

fn random_text() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn input(app: Uuid, server: Uuid, name: &str) -> TargetInput {
    TargetInput {
        app_id: app,
        server_id: server,
        name: name.into(),
        kind: "postgres".into(),
        container: "app-db".into(),
        db_name: "app".into(),
        db_user: "postgres".into(),
        frequency: "daily".into(),
        hour: "3".into(),
        minute: "0".into(),
        retention: "2".into(),
        drill_enabled: true,
        drill_every_days: "7".into(),
        drill_image: "postgres:16-alpine".into(),
        ..TargetInput::default()
    }
}

/// A target whose first run and first drill are at `now` plus the schedule.
async fn new_target(pool: &PgPool, now: i64) -> Uuid {
    let (app, server) = new_app(pool, &[]).await;
    let t = validate_target(&input(app, server, "main")).unwrap();
    assert!(backups::create_target(pool, &t, now).await.unwrap());
    t.id
}

async fn count(pool: &PgPool, sql: &'static str, id: Uuid) -> i64 {
    sqlx::query_scalar(sql)
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

const BACKUPS_OF: &str = "SELECT count(*) FROM backups WHERE target_id = $1";

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_due_target_is_claimed_by_exactly_one_caller() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let now = 1_800_000_000;
    let target = new_target(&pool, now).await;
    // Far in the future, so every concurrent tick sees the target as due.
    let later = now + 5 * 86_400;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let p = pool.clone();
        tasks.push(tokio::spawn(async move {
            backups::enqueue_due_backups(&p, later).await.unwrap()
        }));
    }
    let mut total = 0;
    for t in tasks {
        total += t.await.unwrap();
    }
    assert_eq!(total, 1);
    assert_eq!(count(&pool, BACKUPS_OF, target).await, 1);
    // and the next run moved forward, so an immediate second tick queues nothing
    assert_eq!(backups::enqueue_due_backups(&pool, later).await.unwrap(), 0);
    assert_eq!(count(&pool, BACKUPS_OF, target).await, 1);
    let t = backups::get_target(&pool, target).await.unwrap().unwrap();
    assert!(t.next_run_at > later);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_queued_backup_is_claimed_once_and_a_target_never_has_two_active() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let target = new_target(&pool, 1_800_000_000).await;
    let user = Uuid::new_v4();
    assert!(
        backups::enqueue_backup_now(&pool, target, user)
            .await
            .unwrap()
    );
    // a second request while one is waiting is refused by the unique index
    assert!(
        !backups::enqueue_backup_now(&pool, target, user)
            .await
            .unwrap()
    );

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let p = pool.clone();
        tasks.push(tokio::spawn(async move {
            backups::claim_next_backup(&p).await.unwrap()
        }));
    }
    let mut mine = Vec::new();
    for t in tasks {
        if let Some(row) = t.await.unwrap()
            && row.target_id == target
        {
            mine.push(row);
        }
    }
    assert_eq!(mine.len(), 1, "exactly one worker gets the job");
    assert_eq!(mine[0].status, "running");
    // still active while running
    assert!(
        !backups::enqueue_backup_now(&pool, target, user)
            .await
            .unwrap()
    );

    let done = BackupDone {
        key: "backups/x/1.qbk",
        size: 10,
        sha256: &"a".repeat(64),
    };
    assert!(
        backups::finish_backup(&pool, mine[0].id, Ok(done))
            .await
            .unwrap()
    );
    // finishing twice changes nothing
    assert!(
        !backups::finish_backup(&pool, mine[0].id, Err(("dump_failed", "x")))
            .await
            .unwrap()
    );
    let app = backups::get_target(&pool, target)
        .await
        .unwrap()
        .unwrap()
        .app_id;
    assert!(
        backups::enqueue_backup_now(&pool, target, user)
            .await
            .unwrap()
    );
    // only finished backups count towards what a delete loses, and only this app's
    assert_eq!(backups::backup_count(&pool, app).await.unwrap(), 1);
    assert_eq!(
        backups::backup_count(&pool, Uuid::new_v4()).await.unwrap(),
        0
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn only_one_restore_runs_per_target_and_it_blocks_other_backups() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let target = new_target(&pool, 1_800_000_000).await;
    let user = Uuid::new_v4();
    let source = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO backups (id, target_id, status, trigger, object_key, size_bytes, sha256, finished_at)
         VALUES ($1, $2, 'succeeded', 'manual', 'k', 10, $3, now())",
    )
    .bind(source)
    .bind(target)
    .bind("a".repeat(64))
    .execute(&pool)
    .await
    .unwrap();

    // two clicks at once: exactly one restore starts
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let p = pool.clone();
        tasks.push(tokio::spawn(async move {
            backups::start_restore(&p, target, source, user)
                .await
                .unwrap()
        }));
    }
    let mut started = Vec::new();
    for t in tasks {
        if let Some(ids) = t.await.unwrap() {
            started.push(ids);
        }
    }
    assert_eq!(started.len(), 1);
    let (restore, safety) = started[0];

    // a backup of the same target waits for it, and so does a second restore
    assert!(
        !backups::enqueue_backup_now(&pool, target, user)
            .await
            .unwrap()
    );
    assert!(
        backups::start_restore(&pool, target, source, user)
            .await
            .unwrap()
            .is_none()
    );
    // the refused attempt left no stray safety backup behind
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM backups WHERE target_id = $1")
        .bind(target)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 2);

    let done = BackupDone {
        key: "backups/x/2.qbk",
        size: 10,
        sha256: &"b".repeat(64),
    };
    assert!(
        backups::finish_backup(&pool, safety, Ok(done))
            .await
            .unwrap()
    );
    assert!(
        backups::finish_restore(&pool, restore, Ok(()))
            .await
            .unwrap()
    );
    assert!(
        !backups::finish_restore(&pool, restore, Ok(()))
            .await
            .unwrap()
    );
    assert_eq!(
        backups::get_restore(&pool, restore)
            .await
            .unwrap()
            .unwrap()
            .status,
        "succeeded"
    );
    assert!(
        backups::start_restore(&pool, target, source, user)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn retention_picks_old_successes_and_old_failures_only() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let target = new_target(&pool, 1_800_000_000).await;
    // four successes and one old failure, oldest first
    let mut ids = Vec::new();
    for (i, status) in ["failed", "succeeded", "succeeded", "succeeded", "succeeded"]
        .into_iter()
        .enumerate()
    {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO backups (id, target_id, status, trigger, object_key, finished_at)
             VALUES ($1, $2, $3, 'manual', $4, now() - make_interval(hours => $5))",
        )
        .bind(id)
        .bind(target)
        .bind(status)
        .bind(format!("backups/k/{i}.qbk"))
        .bind(10 - i as i32)
        .execute(&pool)
        .await
        .unwrap();
        ids.push(id);
    }
    let mut v: Vec<Uuid> = backups::retention_candidates(&pool, target, 2)
        .await
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    v.sort();
    let mut want = vec![ids[0], ids[1], ids[2]];
    want.sort();
    assert_eq!(v, want, "the two newest successes stay");
    backups::delete_backup_row(&pool, ids[1]).await.unwrap();
    assert_eq!(count(&pool, BACKUPS_OF, target).await, 4);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_drill_needs_a_successful_backup_and_is_claimed_once() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let now = 1_800_000_000;
    let target = new_target(&pool, now).await;
    let later = now + 30 * 86_400;
    let drills = "SELECT count(*) FROM backup_drills WHERE target_id = $1";

    backups::enqueue_due_drills(&pool, later).await.unwrap();
    assert_eq!(
        count(&pool, drills, target).await,
        0,
        "nothing to restore yet"
    );

    sqlx::query(
        "INSERT INTO backups (id, target_id, status, trigger, object_key, finished_at)
         VALUES ($1, $2, 'succeeded', 'manual', 'k', now())",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .execute(&pool)
    .await
    .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let p = pool.clone();
        tasks.push(tokio::spawn(async move {
            backups::enqueue_due_drills(&p, later).await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(count(&pool, drills, target).await, 1);

    let mut claims = Vec::new();
    for _ in 0..6 {
        let p = pool.clone();
        claims.push(tokio::spawn(async move {
            backups::claim_next_drill(&p).await.unwrap()
        }));
    }
    let mut mine = 0;
    for c in claims {
        if c.await.unwrap().is_some_and(|d| d.target_id == target) {
            mine += 1;
        }
    }
    assert_eq!(mine, 1);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_restart_fails_running_jobs() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let target = new_target(&pool, 1_800_000_000).await;
    assert!(
        backups::enqueue_backup_now(&pool, target, Uuid::new_v4())
            .await
            .unwrap()
    );
    let row = loop {
        if let Some(r) = backups::claim_next_backup(&pool).await.unwrap()
            && r.target_id == target
        {
            break r;
        }
    };
    backups::fail_interrupted(&pool).await.unwrap();
    let after = backups::get_backup(&pool, row.id).await.unwrap().unwrap();
    assert_eq!(after.status, "failed");
    assert_eq!(after.error_code.as_deref(), Some("interrupted"));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn storage_keys_are_sealed_and_a_blank_key_keeps_the_saved_one() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let vault = random_vault();
    let (access, secret) = (random_text(), random_text());
    let new = storage;
    // a store that has never been saved needs both keys
    sqlx::query("DELETE FROM backup_storage")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        backups::save_storage(&pool, &vault, &new("", "")).await,
        Err(backups::BackupDbError::KeysRequired)
    ));
    backups::save_storage(&pool, &vault, &new(&access, &secret))
        .await
        .unwrap();

    let raw: (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT access_key_enc, secret_key_enc FROM backup_storage")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!raw.0.windows(access.len()).any(|w| w == access.as_bytes()));
    assert!(!raw.1.windows(secret.len()).any(|w| w == secret.as_bytes()));

    backups::save_storage(&pool, &vault, &new("", ""))
        .await
        .unwrap();
    let cfg = backups::load_storage(&pool, &vault).await.unwrap().unwrap();
    assert_eq!(cfg.access_key.expose(), access);
    assert_eq!(cfg.secret_key.expose(), secret);
    assert_eq!(cfg.view.object_lock_days, Some(30));
    // another panel key cannot open them
    assert!(backups::load_storage(&pool, &random_vault()).await.is_err());
}

fn storage<'a>(a: &'a str, s: &'a str) -> NewStorage<'a> {
    NewStorage {
        endpoint: "https://s3.example.org",
        region: "us-east-1",
        bucket: "qalaa-backups",
        path_style: true,
        object_lock_days: Some(30),
        access_key: a,
        secret_key: s,
    }
}

fn export<'a>(first: i64, last: i64, hash: &'a str) -> NewExport<'a> {
    NewExport {
        first_id: first,
        last_id: last,
        rows: last - first + 1,
        object_key: "audit/x.qbk",
        file_sha256: hash,
        prev_sha256: hash,
        stored_size: 10,
        stored_sha256: hash,
    }
}

async fn audit_row(pool: &PgPool, days_old: i32, tag: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO audit_log (at, actor_kind, actor_id, action, resource, outcome)
         VALUES (now() - make_interval(days => $1), 'system', $2, 'test.prune', 'audit_log', 'success')
         RETURNING id",
    )
    .bind(days_old)
    .bind(tag)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_audit_log_stays_append_only_and_prunes_only_verified_old_rows() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    // The prune looks at every export, so this test must own the table.
    sqlx::query("DELETE FROM audit_exports")
        .execute(&pool)
        .await
        .unwrap();
    let tag = Uuid::new_v4().to_string();
    let old = audit_row(&pool, 400, &tag).await;
    let young = audit_row(&pool, 10, &tag).await;
    let hash = "b".repeat(64);

    // still append-only for everyone else
    for sql in [
        "DELETE FROM audit_log WHERE id = $1",
        "UPDATE audit_log SET action = 'x' WHERE id = $1",
    ] {
        assert!(sqlx::query(sql).bind(old).execute(&pool).await.is_err());
    }
    assert!(
        sqlx::query("TRUNCATE audit_log")
            .execute(&pool)
            .await
            .is_err()
    );

    // below 365 days is refused outright
    assert!(backups::prune_audit(&pool, 30).await.is_err());
    // no export at all: nothing goes
    assert_eq!(backups::prune_audit(&pool, 365).await.unwrap(), 0);

    // an export that is not verified protects its rows
    let ex = backups::record_export(&pool, &export(old, young, &hash))
        .await
        .unwrap();
    assert_eq!(backups::prune_audit(&pool, 365).await.unwrap(), 0);

    backups::mark_export_verified(&pool, ex).await.unwrap();
    let n = backups::prune_audit(&pool, 365).await.unwrap();
    assert!(n >= 1);
    let left: Vec<i64> = sqlx::query_scalar("SELECT id FROM audit_log WHERE actor_id = $1")
        .bind(&tag)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(left, vec![young], "only the old, exported row is gone");

    // the prune left its own audit row, and the delete path is closed again
    let logged: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'audit.prune'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(logged >= 1);
    assert!(
        sqlx::query("DELETE FROM audit_log WHERE id = $1")
            .bind(young)
            .execute(&pool)
            .await
            .is_err()
    );

    // an unverified earlier export blocks pruning past it
    let older = audit_row(&pool, 500, &tag).await;
    backups::record_export(&pool, &export(older, older, &hash))
        .await
        .unwrap();
    let newer = audit_row(&pool, 450, &tag).await;
    let e2 = backups::record_export(&pool, &export(newer, newer, &"c".repeat(64)))
        .await
        .unwrap();
    backups::mark_export_verified(&pool, e2).await.unwrap();
    assert_eq!(backups::prune_audit(&pool, 365).await.unwrap(), 0);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_daily_audit_export_is_claimed_once() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let vault = random_vault();
    sqlx::query("DELETE FROM backup_storage")
        .execute(&pool)
        .await
        .unwrap();
    backups::save_storage(
        &pool,
        &vault,
        &NewStorage {
            endpoint: "https://s3.example.org",
            region: "us-east-1",
            bucket: "qalaa-backups",
            path_style: true,
            object_lock_days: None,
            access_key: &random_text(),
            secret_key: &random_text(),
        },
    )
    .await
    .unwrap();
    // due now
    sqlx::query("UPDATE backup_storage SET audit_export_next_at = now() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    let now: i64 = sqlx::query_scalar("SELECT extract(epoch from now())::bigint")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let p = pool.clone();
        tasks.push(tokio::spawn(async move {
            backups::claim_audit_export(&p, now, now + 86_400, false)
                .await
                .unwrap()
        }));
    }
    let mut won = 0;
    for t in tasks {
        if t.await.unwrap() {
            won += 1;
        }
    }
    assert_eq!(won, 1);
    assert!(
        backups::claim_audit_export(&pool, now, now + 86_400, true)
            .await
            .unwrap()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_volume_target_keeps_its_pause_setting_and_reads_the_apps_container() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    sqlx::query("UPDATE apps SET current_container = 'shop-1' WHERE id = $1")
        .bind(app)
        .execute(&pool)
        .await
        .unwrap();
    let volume = |name: &str, pause: bool| {
        let mut i = input(app, server, name);
        i.kind = "volume".into();
        i.volume = "shop_uploads".into();
        i.pause_app = pause;
        i.retention = "5".into();
        validate_target(&i).unwrap()
    };
    let paused = volume("uploads", true);
    let live = volume("uploads-live", false);
    for t in [&paused, &live] {
        assert!(
            backups::create_target(&pool, t, 1_800_000_000)
                .await
                .unwrap()
        );
    }
    let p = backups::get_target(&pool, paused.id)
        .await
        .unwrap()
        .unwrap();
    assert!(p.pause_app);
    assert_eq!(p.app_container.as_deref(), Some("shop-1"));
    assert_eq!((p.retention, p.volume.as_str()), (5, "shop_uploads"));
    let l = backups::get_target(&pool, live.id).await.unwrap().unwrap();
    assert!(!l.pause_app);

    // The setting only means something for a volume.
    let mut db = input(app, server, "db");
    db.pause_app = true;
    let db = validate_target(&db).unwrap();
    assert!(
        backups::create_target(&pool, &db, 1_800_000_000)
            .await
            .unwrap()
    );
    assert!(
        !backups::get_target(&pool, db.id)
            .await
            .unwrap()
            .unwrap()
            .pause_app
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_restore_and_a_deploy_or_restart_of_one_app_never_overlap() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let target = new_target(&pool, 1_000).await;
    let app: Uuid = sqlx::query_scalar("SELECT app_id FROM backup_targets WHERE id = $1")
        .bind(target)
        .fetch_one(&pool)
        .await
        .unwrap();
    let source = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO backups (id, target_id, status, trigger, finished_at)
         VALUES ($1, $2, 'succeeded', 'manual', now())",
    )
    .bind(source)
    .bind(target)
    .execute(&pool)
    .await
    .unwrap();
    let user = Uuid::new_v4();
    let deploy = async |key| {
        apps::begin_deployment(&pool, app, common::DIGEST_A, key, user)
            .await
            .unwrap()
    };

    let apps::Begin::Started(running) = deploy("key-before-1").await else {
        panic!("deploy starts");
    };
    assert_eq!(
        backups::start_restore(&pool, target, source, user)
            .await
            .unwrap(),
        None
    );
    sqlx::query("UPDATE deployments SET status = 'failed' WHERE id = $1")
        .bind(running)
        .execute(&pool)
        .await
        .unwrap();

    let (restore, _) = backups::start_restore(&pool, target, source, user)
        .await
        .unwrap()
        .expect("restore starts once the deploy is over");
    assert_eq!(deploy("key-during-1").await, apps::Begin::Busy);
    assert_eq!(
        apps::begin_restart(&pool, app, 60).await.unwrap(),
        apps::RestartAdmit::Busy
    );
    assert!(
        backups::finish_restore(&pool, restore, Ok(()))
            .await
            .unwrap()
    );
    assert!(matches!(
        deploy("key-after-12").await,
        apps::Begin::Started(_)
    ));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn retention_leaves_the_backups_of_another_store_alone() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    sqlx::query("DELETE FROM backup_storage")
        .execute(&pool)
        .await
        .unwrap();
    let vault = random_vault();
    let key = random_text();
    let store = |bucket: &'static str| NewStorage {
        endpoint: "https://s3.example.com",
        region: "us-east-1",
        bucket,
        path_style: true,
        object_lock_days: None,
        access_key: &key,
        secret_key: &key,
    };
    backups::save_storage(&pool, &vault, &store("first"))
        .await
        .unwrap();
    let target = new_target(&pool, 1_800_000_000).await;
    for i in 0..3 {
        sqlx::query(
            "INSERT INTO backups (id, target_id, status, trigger, object_key, finished_at)
             VALUES ($1, $2, 'succeeded', 'manual', $3, now() - make_interval(hours => $4))",
        )
        .bind(Uuid::new_v4())
        .bind(target)
        .bind(format!("backups/k/{i}.qbk"))
        .bind(10 - i)
        .execute(&pool)
        .await
        .unwrap();
    }
    let victims = || async {
        backups::retention_candidates(&pool, target, 1)
            .await
            .unwrap()
            .len()
    };
    assert_eq!(victims().await, 2);
    backups::save_storage(&pool, &vault, &store("second"))
        .await
        .unwrap();
    assert_eq!(victims().await, 0);
    backups::save_storage(&pool, &vault, &store("first"))
        .await
        .unwrap();
    assert_eq!(victims().await, 2);
    sqlx::query("DELETE FROM backup_storage")
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_target_is_edited_paused_and_resumed_without_losing_its_history() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    let now = 1_800_000_000;
    let target = new_target(&pool, now).await;
    assert!(
        backups::enqueue_backup_now(&pool, target, Uuid::new_v4())
            .await
            .unwrap()
    );
    let before = backups::get_target(&pool, target).await.unwrap().unwrap();
    let mut changed = input(before.app_id, before.server_id, "main");
    changed.retention = "30".into();
    changed.hour = "5".into();
    let changed = validate_target(&changed).unwrap();
    assert!(
        backups::update_target(&pool, target, &changed, now)
            .await
            .unwrap()
    );
    let after = backups::get_target(&pool, target).await.unwrap().unwrap();
    assert_eq!((after.retention, after.schedule.hour), (30, 5));
    assert_eq!(after.next_drill_at, before.next_drill_at);
    assert_eq!(count(&pool, BACKUPS_OF, target).await, 1);

    // Paused: nothing is queued however late it is. Resumed: it waits for its next time.
    let late = now + 30 * 86_400;
    assert!(
        backups::set_enabled(&pool, target, false, late)
            .await
            .unwrap()
    );
    assert_eq!(backups::enqueue_due_backups(&pool, late).await.unwrap(), 0);
    let next = after.schedule.next_after(late);
    assert!(
        backups::set_enabled(&pool, target, true, next)
            .await
            .unwrap()
    );
    assert_eq!(
        backups::get_target(&pool, target)
            .await
            .unwrap()
            .unwrap()
            .next_run_at,
        next
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_deleted_apps_finished_backups_stay_downloadable_only_when_kept() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = clean_pool().await;
    for (keep, forget) in [(true, false), (false, false), (true, true)] {
        let target = new_target(&pool, 1_800_000_000).await;
        let app = backups::get_target(&pool, target)
            .await
            .unwrap()
            .unwrap()
            .app_id;
        assert!(
            backups::enqueue_backup_now(&pool, target, Uuid::new_v4())
                .await
                .unwrap()
        );
        let row = backups::claim_next_backup(&pool).await.unwrap().unwrap();
        let done = BackupDone {
            key: "backups/x/1.qbk",
            size: 10,
            sha256: &"a".repeat(64),
        };
        assert!(
            backups::finish_backup(&pool, row.id, Ok(done))
                .await
                .unwrap()
        );

        if forget {
            // a lost server is forgotten with everything on it, records included
            let server: Uuid = sqlx::query_scalar("SELECT server_id FROM apps WHERE id = $1")
                .bind(app)
                .fetch_one(&pool)
                .await
                .unwrap();
            let mut tx = pool.begin().await.unwrap();
            assert!(!forget_store::recovering(&mut tx, server).await.unwrap());
            assert!(
                forget_store::forget_server(&mut tx, server, keep)
                    .await
                    .unwrap()
            );
            tx.commit().await.unwrap();
        } else {
            if keep {
                backups::keep_records(&pool, app).await.unwrap();
            }
            sqlx::query("DELETE FROM apps WHERE id = $1")
                .bind(app)
                .execute(&pool)
                .await
                .unwrap();
        }

        let found = backups::downloadable(&pool, row.id).await.unwrap();
        assert_eq!(found.is_some(), keep);
        if let Some(d) = found {
            assert_eq!(
                (d.target_id, d.object_key.as_str()),
                (None, "backups/x/1.qbk")
            );
        }
    }
    // only the kept ones are listed, and they still count when the storage is changed
    assert_eq!(backups::list_kept(&pool).await.unwrap().len(), 2);
    assert_eq!(backups::stored_backups(&pool).await.unwrap(), 2);
}
