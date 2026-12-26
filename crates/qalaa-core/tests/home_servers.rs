//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.
//! Tests use ids of their own, so they can run side by side with the others.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool};
use qalaa_core::backup::records::{self as backups, TargetInput, validate_target};
use qalaa_core::home::servers::ServerRow;
use qalaa_core::home::store::load_server_rows;
use qalaa_core::monitor::store::{insert_samples, server_up};
use qalaa_core::monitor::{Entity, Sample};
use sqlx::PgPool;
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

fn sample(entity: Entity, metric: &'static str, value: f64) -> Sample {
    Sample {
        entity,
        metric,
        value,
    }
}

async fn row_of(pool: &PgPool, server: Uuid) -> ServerRow {
    load_server_rows(pool, NOW)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.id == server)
        .expect("the server has a row")
}

async fn new_target(pool: &PgPool, app: Uuid, server: Uuid) -> Uuid {
    let t = validate_target(&TargetInput {
        app_id: app,
        server_id: server,
        name: "main".into(),
        kind: "postgres".into(),
        container: "app-db".into(),
        db_name: "app".into(),
        db_user: "postgres".into(),
        frequency: "daily".into(),
        hour: "3".into(),
        minute: "0".into(),
        retention: "2".into(),
        drill_enabled: false,
        drill_every_days: "7".into(),
        drill_image: "postgres:16-alpine".into(),
        ..TargetInput::default()
    })
    .unwrap();
    assert!(backups::create_target(pool, &t, NOW).await.unwrap());
    t.id
}

async fn add_backup(pool: &PgPool, target: Uuid, status: &str, finished_at: i64) {
    sqlx::query(
        "INSERT INTO backups (id, target_id, status, trigger, finished_at)
         VALUES ($1, $2, $3, 'manual', to_timestamp($4))",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .bind(status)
    .bind(finished_at as f64)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_server_with_nothing_stored_has_unknowns_and_no_backup() {
    let pool = pool().await;
    let (_app, server) = new_app(&pool, &[]).await;
    let r = row_of(&pool, server).await;
    assert_eq!((r.up, r.cpu, r.mem, r.disk), (None, None, None, None));
    assert_eq!((r.apps_total, r.apps_running, r.apps_probed), (1, 0, 0));
    assert_eq!(r.last_backup, None);
    assert!(!r.backup_overdue);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_newest_samples_and_the_fullest_disk_are_used() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    insert_samples(
        &pool,
        server,
        &[
            server_up(true),
            sample(Entity::Server, "cpu_pct", 80.0),
            sample(Entity::Server, "mem_pct", 40.0),
            sample(Entity::Disk("/".into()), "disk_pct", 55.0),
            sample(Entity::Disk("/data".into()), "disk_pct", 91.0),
            sample(Entity::App(app), "app_health_ok", 1.0),
        ],
    )
    .await
    .unwrap();
    // A later round replaces the earlier cpu value.
    insert_samples(&pool, server, &[sample(Entity::Server, "cpu_pct", 30.0)])
        .await
        .unwrap();
    let r = row_of(&pool, server).await;
    assert_eq!(r.up, Some(true));
    assert_eq!(r.cpu, Some(30.0));
    assert_eq!(r.mem, Some(40.0));
    assert_eq!(r.disk, Some(91.0));
    assert_eq!((r.apps_total, r.apps_running, r.apps_probed), (1, 1, 1));

    insert_samples(
        &pool,
        server,
        &[sample(Entity::App(app), "app_health_ok", 0.0)],
    )
    .await
    .unwrap();
    let r = row_of(&pool, server).await;
    assert_eq!((r.apps_running, r.apps_probed), (0, 1));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn only_a_succeeded_backup_counts_and_a_missed_schedule_is_overdue() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let target = new_target(&pool, app, server).await;

    add_backup(&pool, target, "failed", NOW - 60).await;
    assert_eq!(row_of(&pool, server).await.last_backup, None);

    add_backup(&pool, target, "succeeded", NOW - 7200).await;
    add_backup(&pool, target, "succeeded", NOW - 3600).await;
    assert_eq!(row_of(&pool, server).await.last_backup, Some(NOW - 3600));

    // Next run was set from NOW, so it is in the future: not overdue yet.
    assert!(!row_of(&pool, server).await.backup_overdue);
    sqlx::query("UPDATE backup_targets SET next_run_at = to_timestamp($2) WHERE id = $1")
        .bind(target)
        .bind((NOW - 10) as f64)
        .execute(&pool)
        .await
        .unwrap();
    assert!(row_of(&pool, server).await.backup_overdue);

    sqlx::query("UPDATE backup_targets SET enabled = false WHERE id = $1")
        .bind(target)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !row_of(&pool, server).await.backup_overdue,
        "a switched off target is never overdue"
    );
}
