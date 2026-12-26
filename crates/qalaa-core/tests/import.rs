//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool, vault};
use qalaa_core::apps;
use qalaa_core::apps::import::{self as import, UNPINNED_DIGEST};
use uuid::Uuid;

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn importing_registers_apps_with_sealed_env_and_twice_creates_nothing_new() {
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    let tag = &Uuid::new_v4().simple().to_string()[..10];
    let file = format!(
        r#"[{{"name":"imp-{tag}","dockerImage":"ghcr.io/acme/web:1","env":"APP_MODE=live"}},
            {{"name":"git-{tag}","sourceType":"github"}}]"#
    );
    let plan = import::parse(&file).unwrap();
    assert_eq!((plan.apps.len(), plan.skipped.len()), (1, 1));

    let first = import::apply(&pool, &vault(), server, &plan.apps).await;
    assert_eq!(first.created.len(), 1);
    let (id, name) = &first.created[0];
    assert_eq!(name, &format!("imp-{tag}"));
    let rec = apps::get_app(&pool, *id).await.unwrap().unwrap();
    assert_eq!(rec.server_id, server);
    assert_eq!(rec.pinned_digest, UNPINNED_DIGEST);
    assert_eq!(rec.current_container, None);
    assert_eq!(
        apps::open_env(&vault(), *id, &rec.env_enc).unwrap(),
        vec![("APP_MODE".to_owned(), "live".to_owned())]
    );

    let again = import::apply(&pool, &vault(), server, &plan.apps).await;
    assert!(again.created.is_empty());
    assert_eq!(again.skipped[0].reason, "import.skip.exists");
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_unknown_server_is_refused_and_writes_nothing() {
    let pool = pool().await;
    let tag = &Uuid::new_v4().simple().to_string()[..10];
    let plan = import::parse(&format!(
        r#"[{{"name":"nosrv-{tag}","dockerImage":"a/b"}}]"#
    ))
    .unwrap();
    let out = import::apply(&pool, &vault(), Uuid::new_v4(), &plan.apps).await;
    assert_eq!(out.stopped, Some(import::ApplyError::NoServer));
    assert!(out.created.is_empty());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_failure_in_the_middle_reports_what_was_already_created() {
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    let tag = &Uuid::new_v4().simple().to_string()[..10];
    let file = format!(
        r#"[{{"name":"a-{tag}","dockerImage":"a/b"}},{{"name":"b-{tag}","dockerImage":"a/b"}},
            {{"name":"c-{tag}","dockerImage":"a/b"}}]"#
    );
    let mut plan = import::parse(&file).unwrap();
    // The database refuses port 0.
    plan.apps[1].port = 0;
    let out = import::apply(&pool, &vault(), server, &plan.apps).await;
    assert_eq!(out.stopped, Some(import::ApplyError::Store));
    assert_eq!(out.created.len(), 1);
    assert_eq!(out.created[0].1, format!("a-{tag}"));
}
