//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. The database is shared, so every check is on the
//! rows this test created, all dated far enough back to be past the retention.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{DIGEST_A, DIGEST_B, new_app, pool};
use qalaa_core::history;
use sqlx::PgPool;
use uuid::Uuid;

/// Longer than any other test needs its rows: they are all dated today.
const DAYS: u32 = 3000;
const DIGEST_C: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

async fn deployment(pool: &PgPool, app: Uuid, digest: &str, status: &str, age: i32) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO deployments (id, app_id, digest, status, idempotency_key, logs, created_at, finished_at)
         VALUES ($1, $2, $3, $4, $5, 'log',
                 now() - make_interval(days => $6), now() - make_interval(days => $6))",
    )
    .bind(id)
    .bind(app)
    .bind(digest)
    .bind(status)
    .bind(id.to_string())
    .bind(age)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn build(pool: &PgPool, app: Uuid, digest: Option<&str>, waiting: bool, age: i32) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO builds (id, app_id, commit_sha, status, source, delivery_id, image_digest,
                             deploy_result, logs, created_at)
         VALUES ($1, $2, repeat('a', 40), $3, 'manual', $4, $5, $6, 'log',
                 now() - make_interval(days => $7))",
    )
    .bind(id)
    .bind(app)
    .bind(if digest.is_some() {
        "succeeded"
    } else {
        "failed"
    })
    .bind(id.to_string())
    .bind(digest)
    .bind(waiting.then_some("waiting"))
    .bind(age)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn left(pool: &PgPool, table: &str, app: Uuid) -> Vec<Uuid> {
    let sql = format!("SELECT id FROM {table} WHERE app_id = $1 ORDER BY created_at DESC");
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(app)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn old_history_goes_and_what_rollback_and_the_running_version_need_stays() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    sqlx::query("UPDATE apps SET pinned_digest = $2 WHERE id = $1")
        .bind(app)
        .bind(DIGEST_A)
        .execute(&pool)
        .await
        .unwrap();

    let running = deployment(&pool, app, DIGEST_A, "succeeded", 4000).await;
    let target = deployment(&pool, app, DIGEST_B, "succeeded", 4001).await;
    deployment(&pool, app, DIGEST_B, "succeeded", 4002).await;
    deployment(&pool, app, DIGEST_C, "failed", 4003).await;

    let newest = build(&pool, app, None, false, 4000).await;
    let of_running = build(&pool, app, Some(DIGEST_A), false, 4001).await;
    let waiting = build(&pool, app, Some(DIGEST_C), true, 4002).await;
    build(&pool, app, Some(DIGEST_A), false, 4003).await;
    build(&pool, app, None, false, 4004).await;

    history::prune(&pool, DAYS).await.unwrap();

    assert_eq!(left(&pool, "deployments", app).await, [running, target]);
    assert_eq!(
        left(&pool, "builds", app).await,
        [newest, of_running, waiting]
    );
    let logged: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM deployments WHERE app_id = $1 AND logs IS NOT NULL")
            .bind(app)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(logged, [running], "only the newest keeps its log");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn nothing_is_removed_until_a_number_of_days_is_chosen() {
    let pool = pool().await;
    history::set_retention_days(&pool, Some(90)).await.unwrap();
    assert_eq!(history::retention_days(&pool).await.unwrap(), Some(90));
    history::set_retention_days(&pool, None).await.unwrap();
    assert_eq!(history::retention_days(&pool).await.unwrap(), None);
    assert!(history::set_retention_days(&pool, Some(1)).await.is_err());
}
