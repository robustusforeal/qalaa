//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{DIGEST_A, DIGEST_B, new_app, pool};
use qalaa_core::apps;
use qalaa_core::autorollback::Watch;
use qalaa_core::autorollback::store as watch_store;
use qalaa_core::deploy::gate::Policy;
use qalaa_core::deploy::gate_store::{self as gate, Decided, Requested};
use uuid::Uuid;

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_rules_default_to_off_and_round_trip() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    assert_eq!(
        gate::get_policy(&pool, app).await.unwrap(),
        Policy::default()
    );
    let p = Policy {
        require_approval: true,
        approval_hours: 48,
        freeze_days: 0b001_0000,
        freeze_start: 960,
        freeze_end: 1440,
    };
    assert!(gate::set_policy(&pool, app, &p).await.unwrap());
    assert_eq!(gate::get_policy(&pool, app).await.unwrap(), p);
    assert!(
        !gate::set_policy(&pool, Uuid::new_v4(), &p).await.unwrap(),
        "an app that does not exist"
    );

    assert_eq!(
        watch_store::get(&pool, app).await.unwrap(),
        Watch::default()
    );
    let w = Watch {
        enabled: true,
        watch_secs: 600,
        fail_percent: 25,
    };
    assert!(watch_store::set(&pool, app, &w).await.unwrap());
    assert_eq!(watch_store::get(&pool, app).await.unwrap(), w);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_second_user_approves_once_and_the_requester_cannot() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());

    let Requested::New(id) = gate::request(&pool, app, DIGEST_A, alice, 24, false, "key-0001")
        .await
        .unwrap()
    else {
        panic!("the first request is new");
    };
    assert_eq!(
        gate::request(&pool, app, DIGEST_A, bob, 24, false, "key-0002")
            .await
            .unwrap(),
        Requested::Existing(id),
        "one open request per app"
    );
    assert_eq!(gate::pending_for(&pool, app).await.unwrap().unwrap().id, id);

    assert_eq!(
        gate::decide(&pool, id, app, alice, true).await.unwrap(),
        Decided::Own
    );
    assert_eq!(
        gate::decide(&pool, id, Uuid::new_v4(), bob, true)
            .await
            .unwrap(),
        Decided::Missing,
        "another app's request"
    );
    let Decided::Done(done) = gate::decide(&pool, id, app, bob, true).await.unwrap() else {
        panic!("a second user approves");
    };
    assert_eq!(
        (done.status.as_str(), done.requested_by),
        ("approved", alice)
    );
    assert_eq!(
        gate::decide(&pool, id, app, bob, true).await.unwrap(),
        Decided::NotPending,
        "two clicks decide once"
    );
    assert!(gate::pending_for(&pool, app).await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_requester_can_withdraw_and_a_late_approval_is_refused() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let (alice, bob) = (Uuid::new_v4(), Uuid::new_v4());

    let Requested::New(id) = gate::request(&pool, app, DIGEST_A, alice, 24, true, "key-0001")
        .await
        .unwrap()
    else {
        panic!("new");
    };
    let Decided::Done(done) = gate::decide(&pool, id, app, alice, false).await.unwrap() else {
        panic!("the requester may refuse");
    };
    assert!(done.override_freeze);
    assert_eq!(done.status, "refused");

    let Requested::New(late) = gate::request(&pool, app, DIGEST_A, alice, 24, false, "key-0001")
        .await
        .unwrap()
    else {
        panic!("a refused request does not block a new one");
    };
    sqlx::query(
        "UPDATE deploy_approvals SET expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(late)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        gate::decide(&pool, late, app, bob, true).await.unwrap(),
        Decided::NotPending,
        "it expired while it waited"
    );
    assert_eq!(
        gate::get(&pool, late).await.unwrap().unwrap().status,
        "expired"
    );
    assert!(matches!(
        gate::request(&pool, app, DIGEST_A, alice, 24, false, "key-0001")
            .await
            .unwrap(),
        Requested::New(_)
    ));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn another_digest_is_not_taken_for_the_waiting_request_and_its_key_is_kept() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let alice = Uuid::new_v4();
    let Requested::New(id) = gate::request(&pool, app, DIGEST_A, alice, 24, false, "key-keep-01")
        .await
        .unwrap()
    else {
        panic!("new");
    };
    assert_eq!(
        gate::request(&pool, app, DIGEST_B, alice, 24, false, "key-keep-02")
            .await
            .unwrap(),
        Requested::Different(id)
    );
    assert_eq!(
        gate::get(&pool, id).await.unwrap().unwrap().idempotency_key,
        "key-keep-01"
    );
    assert!(!apps::key_used(&pool, app, "key-keep-01").await.unwrap());
}
