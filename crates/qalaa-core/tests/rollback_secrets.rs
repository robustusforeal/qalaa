//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{DIGEST_A, DIGEST_B, new_app, pool, vault};
use qalaa_core::apps::env::{self as app_env, Change, Edited};
use qalaa_core::apps::{self, Begin, Finish};
use uuid::Uuid;

async fn deploy_ok(pool: &sqlx::PgPool, app: Uuid, digest: &str, key: &str) -> Uuid {
    let Begin::Started(id) = apps::begin_deployment(pool, app, digest, key, Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("expected Started");
    };
    let f = Finish {
        id,
        app,
        digest,
        container: "qalaa-x-1",
        error_code: None,
        error: None,
        logs: None,
    };
    assert!(apps::finish_deployment(pool, &f, true).await.unwrap());
    id
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn rollback_reuses_the_deploy_exclusion_and_key_and_marks_the_row() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let first = deploy_ok(&pool, app, DIGEST_A, "key-first-01").await;
    deploy_ok(&pool, app, DIGEST_B, "key-second-1").await;

    // Only the digest the app no longer runs is offered.
    let targets = apps::list_rollback_targets(&pool, app, 10).await.unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].id, first);
    let current = apps::get_app(&pool, app).await.unwrap().unwrap();
    let picked = apps::pick_rollback(&targets, first, &current.pinned_digest).unwrap();
    assert_eq!(picked.digest, DIGEST_A);

    let by = Uuid::new_v4();
    let Begin::Started(rb) = apps::begin_rollback(&pool, app, DIGEST_A, "key-rollbk-1", by, first)
        .await
        .unwrap()
    else {
        panic!("expected Started");
    };
    let again = apps::begin_rollback(&pool, app, DIGEST_A, "key-rollbk-1", by, first)
        .await
        .unwrap();
    assert_eq!(
        again,
        Begin::Replay(rb),
        "same key does not roll back twice"
    );
    let busy = apps::begin_deployment(&pool, app, DIGEST_B, "key-other-01", by)
        .await
        .unwrap();
    assert_eq!(busy, Begin::Busy, "one deploy or rollback at a time");
    let reuse = apps::begin_rollback(&pool, app, DIGEST_B, "key-rollbk-1", by, first)
        .await
        .unwrap();
    assert_eq!(reuse, Begin::KeyReuse);

    let rows = apps::list_deployments(&pool, app, 10).await.unwrap();
    assert_eq!(rows[0].id, rb);
    assert_eq!(rows[0].rollback_of, Some(first));
    assert!(rows[1..].iter().all(|r| r.rollback_of.is_none()));

    let f = Finish {
        id: rb,
        app,
        digest: DIGEST_A,
        container: "qalaa-x-2",
        error_code: None,
        error: None,
        logs: None,
    };
    assert!(apps::finish_deployment(&pool, &f, true).await.unwrap());
    let now = apps::get_app(&pool, app).await.unwrap().unwrap();
    assert_eq!(now.pinned_digest, DIGEST_A);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_failed_deploy_is_never_a_rollback_target() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let Begin::Started(bad) =
        apps::begin_deployment(&pool, app, DIGEST_B, "key-bad-0001", Uuid::new_v4())
            .await
            .unwrap()
    else {
        panic!("expected Started");
    };
    let f = Finish {
        id: bad,
        app,
        digest: DIGEST_B,
        container: "c",
        error_code: Some("health_timeout"),
        error: Some("x"),
        logs: None,
    };
    assert!(apps::finish_deployment(&pool, &f, false).await.unwrap());
    assert!(
        apps::list_rollback_targets(&pool, app, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

fn set(name: &str, value: &str) -> Change {
    Change::Set {
        name: name.into(),
        value: value.into(),
    }
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn secrets_are_sealed_replaced_deleted_and_only_names_are_listed() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let v = vault();

    let edit = |c: Change| {
        let (pool, v) = (pool.clone(), vault());
        async move { app_env::change_env(&pool, &v, app, &c).await.unwrap() }
    };
    assert_eq!(
        edit(set("DB_PASSWORD", "first-value-123")).await,
        Edited::Done
    );
    assert_eq!(edit(set("API_KEY", "another-secret-9")).await, Edited::Done);
    assert_eq!(
        edit(set("DB_PASSWORD", "second-value-456")).await,
        Edited::Done
    );

    let rec = apps::get_app(&pool, app).await.unwrap().unwrap();
    let raw = String::from_utf8_lossy(&rec.env_enc).into_owned();
    assert!(!raw.contains("second-value") && !raw.contains("DB_PASSWORD"));
    let env = apps::open_env(&v, app, &rec.env_enc).unwrap();
    assert_eq!(
        env,
        vec![
            ("DB_PASSWORD".to_owned(), "second-value-456".to_owned()),
            ("API_KEY".to_owned(), "another-secret-9".to_owned())
        ]
    );

    let meta = app_env::changed_at(&pool, app).await.unwrap();
    assert_eq!(meta.len(), 2);
    assert!(meta.contains_key("DB_PASSWORD") && meta.contains_key("API_KEY"));
    // The metadata table has no place for a value.
    let dump = format!("{meta:?}");
    assert!(!dump.contains("second-value") && !dump.contains("another-secret"));

    assert_eq!(
        edit(Change::Delete {
            name: "API_KEY".into()
        })
        .await,
        Edited::Done
    );
    assert_eq!(
        edit(Change::Delete {
            name: "API_KEY".into()
        })
        .await,
        Edited::NoVar
    );
    assert_eq!(app_env::changed_at(&pool, app).await.unwrap().len(), 1);
    assert_eq!(
        edit(set("lower", "x")).await,
        Edited::Refused("secrets.invalid.name")
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn two_edits_at_once_both_survive() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let tasks: Vec<_> = (0..6)
        .map(|i| {
            let pool = pool.clone();
            tokio::spawn(async move {
                app_env::change_env(&pool, &vault(), app, &set(&format!("VAR_{i}"), "v"))
                    .await
                    .unwrap()
            })
        })
        .collect();
    for t in tasks {
        assert_eq!(t.await.unwrap(), Edited::Done);
    }
    let rec = apps::get_app(&pool, app).await.unwrap().unwrap();
    assert_eq!(
        apps::open_env(&vault(), app, &rec.env_enc).unwrap().len(),
        6
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_unknown_app_is_reported_not_created() {
    let pool = pool().await;
    let r = app_env::change_env(&pool, &vault(), Uuid::new_v4(), &set("A", "1"))
        .await
        .unwrap();
    assert_eq!(r, Edited::NoApp);
}
