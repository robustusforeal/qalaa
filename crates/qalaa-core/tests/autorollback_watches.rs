//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. The stored watches of automatic rollback.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{drop_server, new_app, pool};
use qalaa_core::autorollback::Watch;
use qalaa_core::autorollback::store::{self as store, Watched};
use uuid::Uuid;

async fn deployment(pool: &sqlx::PgPool, app: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO deployments (id, app_id, digest, status, idempotency_key)
         VALUES ($1, $2, $3, 'succeeded', $4)",
    )
    .bind(id)
    .bind(app)
    .bind(format!("sha256:{}", "a".repeat(64)))
    .bind(id.to_string())
    .execute(pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_watch_is_kept_until_it_ends_and_a_newer_one_replaces_it() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let watch = |deployment| Watched {
        app,
        deployment,
        container: format!("c-{deployment}"),
        digest: format!("sha256:{}", "a".repeat(64)),
        watch: Watch {
            enabled: true,
            watch_secs: 600,
            fail_percent: 25,
        },
        elapsed_secs: 0,
    };
    let mine = |all: Vec<Watched>| all.into_iter().filter(|w| w.app == app).collect::<Vec<_>>();
    let (old, new) = (deployment(&pool, app).await, deployment(&pool, app).await);

    store::start_watch(&pool, &watch(old)).await.unwrap();
    store::start_watch(&pool, &watch(new)).await.unwrap();
    // The superseded watch ending must not end the newer one.
    store::end_watch(&pool, old).await.unwrap();
    let kept = mine(store::watches(&pool).await.unwrap());
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].deployment, new);
    assert_eq!(kept[0].watch, watch(new).watch);
    assert!(kept[0].elapsed_secs < 60);

    store::end_watch(&pool, new).await.unwrap();
    assert!(mine(store::watches(&pool).await.unwrap()).is_empty());

    drop_server(&pool, server).await;
}
