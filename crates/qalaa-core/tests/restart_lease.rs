//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.
//! The database is shared, so every check is on the rows this test created.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{DIGEST_A, DIGEST_B, new_app, pool};
use qalaa_core::apps::{self, Begin, RestartAdmit};
use qalaa_core::store::{self, TargetUpdate};
use uuid::Uuid;

async fn deploy(pool: &sqlx::PgPool, app: Uuid, key: &str) -> Begin {
    apps::begin_deployment(pool, app, DIGEST_B, key, Uuid::new_v4())
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_restart_is_refused_while_a_deployment_is_pending_or_running() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let Begin::Started(dep) = deploy(&pool, app, "key-lease-01").await else {
        panic!("the deploy must start");
    };
    assert_eq!(
        apps::begin_restart(&pool, app, 60).await.unwrap(),
        RestartAdmit::Busy
    );
    assert!(apps::mark_running(&pool, dep).await.unwrap());
    assert_eq!(
        apps::begin_restart(&pool, app, 60).await.unwrap(),
        RestartAdmit::Busy,
        "running also blocks"
    );
    assert_eq!(
        apps::begin_restart(&pool, Uuid::new_v4(), 60)
            .await
            .unwrap(),
        RestartAdmit::NoApp
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_live_lease_refuses_deploys_and_a_second_restart_and_an_ended_one_does_not() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    assert_eq!(
        apps::begin_restart(&pool, app, 60).await.unwrap(),
        RestartAdmit::Admitted
    );
    assert_eq!(deploy(&pool, app, "key-lease-02").await, Begin::Busy);
    assert_eq!(
        apps::begin_rollback(
            &pool,
            app,
            DIGEST_A,
            "key-lease-03",
            Uuid::new_v4(),
            Uuid::new_v4()
        )
        .await
        .unwrap(),
        Begin::Busy
    );
    assert_eq!(
        apps::begin_restart(&pool, app, 60).await.unwrap(),
        RestartAdmit::Busy
    );
    apps::end_restart(&pool, app).await.unwrap();
    assert!(matches!(
        deploy(&pool, app, "key-lease-04").await,
        Begin::Started(_)
    ));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_expired_lease_does_not_block() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    sqlx::query("UPDATE apps SET restart_until = now() - interval '1 minute' WHERE id = $1")
        .bind(app)
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        deploy(&pool, app, "key-lease-05").await,
        Begin::Started(_)
    ));
    let (other, _) = new_app(&pool, &[]).await;
    sqlx::query("UPDATE apps SET restart_until = now() - interval '1 minute' WHERE id = $1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        apps::begin_restart(&pool, other, 60).await.unwrap(),
        RestartAdmit::Admitted
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_server_edit_needs_the_loaded_target_and_no_running_work() {
    let pool = pool().await;
    let (app, server_id) = new_app(&pool, &[]).await;
    let loaded = store::get_server(&pool, server_id).await.unwrap().unwrap();

    // Work is running on an app of the server: refused, nothing changed.
    assert_eq!(
        apps::begin_restart(&pool, app, 60).await.unwrap(),
        RestartAdmit::Admitted
    );
    let busy = store::update_server_target(&pool, &loaded, "198.51.100.9", 2222, "ops", "SHA256:n")
        .await
        .unwrap();
    assert_eq!(busy, TargetUpdate::Busy);
    apps::end_restart(&pool, app).await.unwrap();

    let done = store::update_server_target(&pool, &loaded, "198.51.100.9", 2222, "ops", "SHA256:n")
        .await
        .unwrap();
    assert_eq!(done, TargetUpdate::Done);
    let now = store::get_server(&pool, server_id).await.unwrap().unwrap();
    assert_eq!(
        (now.host.as_str(), now.port, now.ssh_user.as_str(), now.id),
        ("198.51.100.9", 2222, "ops", server_id)
    );

    // A second confirmation from the same stale snapshot changes nothing.
    let stale =
        store::update_server_target(&pool, &loaded, "198.51.100.10", 22, "root", "SHA256:m")
            .await
            .unwrap();
    assert_eq!(stale, TargetUpdate::Changed);
    let after = store::get_server(&pool, server_id).await.unwrap().unwrap();
    assert_eq!(after.host, "198.51.100.9");
}
