//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{DIGEST_A, DIGEST_B, new_app, pool, vault};
use qalaa_core::apps::{self, Begin, Finish};
use qalaa_core::store;
use uuid::Uuid;

fn finish<'a>(id: Uuid, app: Uuid, digest: &'a str, code: Option<&'a str>) -> Finish<'a> {
    Finish {
        id,
        app,
        digest,
        container: "qalaa-x-1",
        error_code: code,
        error: code.map(|_| "boom"),
        logs: None,
    }
}

async fn started(pool: &sqlx::PgPool, app: Uuid, digest: &str, key: &str) -> Uuid {
    match apps::begin_deployment(pool, app, digest, key, Uuid::new_v4())
        .await
        .unwrap()
    {
        Begin::Started(id) => id,
        other => panic!("expected Started, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn only_one_deploy_runs_at_a_time_per_app() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let first = started(&pool, app, DIGEST_A, "key-aaaaaaaa").await;
    let second = apps::begin_deployment(&pool, app, DIGEST_B, "key-bbbbbbbb", Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(second, Begin::Busy);

    assert!(apps::mark_running(&pool, first).await.unwrap());
    let still = apps::begin_deployment(&pool, app, DIGEST_B, "key-cccccccc", Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(still, Begin::Busy, "running also blocks");

    assert!(
        apps::finish_deployment(&pool, &finish(first, app, DIGEST_A, None), true)
            .await
            .unwrap()
    );
    started(&pool, app, DIGEST_B, "key-dddddddd").await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn concurrent_submits_start_exactly_one_deploy() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let pool = pool.clone();
            tokio::spawn(async move {
                apps::begin_deployment(
                    &pool,
                    app,
                    DIGEST_A,
                    &format!("race-key-{i}"),
                    Uuid::new_v4(),
                )
                .await
                .unwrap()
            })
        })
        .collect();
    let mut outcomes = Vec::new();
    for t in tasks {
        outcomes.push(t.await.unwrap());
    }
    let started = outcomes
        .iter()
        .filter(|o| matches!(o, Begin::Started(_)))
        .count();
    let busy = outcomes.iter().filter(|o| **o == Begin::Busy).count();
    assert_eq!((started, busy), (1, 7), "{outcomes:?}");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_double_submit_with_the_same_key_deploys_once() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let id = started(&pool, app, DIGEST_A, "same-key-1").await;
    let again = apps::begin_deployment(&pool, app, DIGEST_A, "same-key-1", Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(again, Begin::Replay(id));

    // Even after it finished, the replay still answers with the old row.
    assert!(
        apps::finish_deployment(&pool, &finish(id, app, DIGEST_A, None), true)
            .await
            .unwrap()
    );
    let later = apps::begin_deployment(&pool, app, DIGEST_A, "same-key-1", Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(later, Begin::Replay(id));

    let other = apps::begin_deployment(&pool, app, DIGEST_B, "same-key-1", Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(other, Begin::KeyReuse);
    assert_eq!(
        apps::list_deployments(&pool, app, 10).await.unwrap().len(),
        1
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn success_moves_the_app_and_failure_does_not() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;

    let bad = started(&pool, app, DIGEST_B, "key-fail-01").await;
    assert!(
        apps::finish_deployment(
            &pool,
            &finish(bad, app, DIGEST_B, Some("health_timeout")),
            false
        )
        .await
        .unwrap()
    );
    let rec = apps::get_app(&pool, app).await.unwrap().unwrap();
    assert_eq!(rec.pinned_digest, DIGEST_A);
    assert_eq!(rec.current_container, None);

    let good = started(&pool, app, DIGEST_B, "key-good-01").await;
    assert!(
        apps::finish_deployment(&pool, &finish(good, app, DIGEST_B, None), true)
            .await
            .unwrap()
    );
    let rec = apps::get_app(&pool, app).await.unwrap().unwrap();
    assert_eq!(rec.pinned_digest, DIGEST_B);
    assert_eq!(rec.current_container.as_deref(), Some("qalaa-x-1"));

    // A finished deployment cannot be finished again.
    assert!(
        !apps::finish_deployment(&pool, &finish(good, app, DIGEST_A, Some("x")), false)
            .await
            .unwrap()
    );
    let rows = apps::list_deployments(&pool, app, 10).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].error_code.as_deref(), Some("health_timeout"));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn env_is_stored_encrypted_and_opens_with_the_vault() {
    let pool = pool().await;
    let env = vec![("DB_PASSWORD".to_owned(), "correct-horse-battery".to_owned())];
    let (app, _) = new_app(&pool, &env).await;
    let rec = apps::get_app(&pool, app).await.unwrap().unwrap();
    let raw = String::from_utf8_lossy(&rec.env_enc);
    assert!(!raw.contains("correct-horse") && !raw.contains("DB_PASSWORD"));
    assert_eq!(apps::open_env(&vault(), app, &rec.env_enc).unwrap(), env);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_server_with_apps_cannot_be_removed() {
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    let err = store::remove_server(&pool, server).await.unwrap_err();
    assert!(err.as_database_error().unwrap().is_foreign_key_violation());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_database_refuses_a_tag_as_digest() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let r = apps::begin_deployment(&pool, app, "latest", "key-tag-001", Uuid::new_v4()).await;
    assert!(r.is_err(), "digest CHECK must reject a tag");
}
