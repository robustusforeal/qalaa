//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. Covers the SQL of `volumes_store`; every row is
//! one the test made (apps and servers are new and removed at the end).

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{drop_server, new_app, pool};
use qalaa_core::volumes::store::{self as volumes_store, AddOutcome};
use sqlx::PgPool;
use uuid::Uuid;

async fn app_name(pool: &PgPool, app: Uuid) -> String {
    sqlx::query_scalar("SELECT name FROM apps WHERE id = $1")
        .bind(app)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_volume_is_named_after_the_app_listed_mounted_and_detached() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let name = app_name(&pool, app).await;

    assert_eq!(
        volumes_store::add(&pool, app, "data", "/data")
            .await
            .unwrap(),
        AddOutcome::Added
    );
    let rows = volumes_store::list(&pool, app).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].volume, format!("qalaa-{name}-data"));
    let mounts = volumes_store::mounts(&pool, app).await.unwrap();
    assert_eq!(mounts[0].volume, rows[0].volume);
    assert_eq!(mounts[0].path, "/data");

    assert!(volumes_store::remove(&pool, app, "data").await.unwrap());
    assert!(!volumes_store::remove(&pool, app, "data").await.unwrap());
    assert!(volumes_store::list(&pool, app).await.unwrap().is_empty());
    drop_server(&pool, server).await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn duplicates_overlaps_the_limit_and_unknown_apps_are_refused() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    assert_eq!(
        volumes_store::add(&pool, app, "data", "/data")
            .await
            .unwrap(),
        AddOutcome::Added
    );
    // Same name, same path, and a path inside or above an existing one.
    assert_eq!(
        volumes_store::add(&pool, app, "data", "/other")
            .await
            .unwrap(),
        AddOutcome::Taken
    );
    assert_eq!(
        volumes_store::add(&pool, app, "again", "/data")
            .await
            .unwrap(),
        AddOutcome::Taken
    );
    assert_eq!(
        volumes_store::add(&pool, app, "inner", "/data/sub")
            .await
            .unwrap(),
        AddOutcome::Overlap
    );
    assert_eq!(
        volumes_store::add(&pool, app, "outer", "/da")
            .await
            .unwrap(),
        AddOutcome::Added
    );
    for i in 1..7 {
        assert_eq!(
            volumes_store::add(&pool, app, &format!("v{i}"), &format!("/mnt/v{i}"))
                .await
                .unwrap(),
            AddOutcome::Added
        );
    }
    assert_eq!(
        volumes_store::add(&pool, app, "extra", "/mnt/extra")
            .await
            .unwrap(),
        AddOutcome::Limit
    );
    assert_eq!(
        volumes_store::add(&pool, Uuid::new_v4(), "data", "/data")
            .await
            .unwrap(),
        AddOutcome::NoApp
    );
    drop_server(&pool, server).await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_same_docker_volume_cannot_belong_to_two_apps() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let (other, other_server) = new_app(&pool, &[]).await;
    // Another app already holds the Docker name this app would build.
    let name = app_name(&pool, app).await;
    sqlx::query(
        "INSERT INTO app_volumes (volume, app_id, name, mount_path) VALUES ($1, $2, 'x', '/x')",
    )
    .bind(format!("qalaa-{name}-data"))
    .bind(other)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        volumes_store::add(&pool, app, "data", "/data")
            .await
            .unwrap(),
        AddOutcome::Taken
    );
    drop_server(&pool, server).await;
    drop_server(&pool, other_server).await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_managed_database_row_is_not_an_app_for_volumes_or_delete() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    assert!(!volumes_store::is_database(&pool, app).await.unwrap());
    sqlx::query(
        "INSERT INTO managed_databases (app_id, engine, container) VALUES ($1, 'postgres', 'qalaa-db-t')",
    )
    .bind(app)
    .execute(&pool)
    .await
    .unwrap();
    assert!(volumes_store::is_database(&pool, app).await.unwrap());
    assert_eq!(
        volumes_store::add(&pool, app, "data", "/data")
            .await
            .unwrap(),
        AddOutcome::NoApp
    );
    assert!(!volumes_store::delete_app(&pool, app, None).await.unwrap());
    drop_server(&pool, server).await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn deleting_the_app_removes_its_volume_rows() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    assert_eq!(
        volumes_store::add(&pool, app, "data", "/data")
            .await
            .unwrap(),
        AddOutcome::Added
    );
    // A serving container the caller did not know about blocks the delete.
    assert!(
        !volumes_store::delete_app(&pool, app, Some("other"))
            .await
            .unwrap()
    );
    assert!(volumes_store::delete_app(&pool, app, None).await.unwrap());
    assert!(!volumes_store::delete_app(&pool, app, None).await.unwrap());
    assert!(volumes_store::list(&pool, app).await.unwrap().is_empty());
    drop_server(&pool, server).await;
}
