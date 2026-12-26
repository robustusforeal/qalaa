//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::HashMap;

use common::{DIGEST_A, DIGEST_B, new_app, pool};
use qalaa_core::apps::{self, Begin, DeployStatus};
use qalaa_core::deploy::rollout_store::{self as rollout_store, Rollout};
use qalaa_core::proxy::store as proxy_store;
use uuid::Uuid;

async fn open_rollout(pool: &sqlx::PgPool) -> (Uuid, Uuid, Rollout) {
    let (app, server) = new_app(pool, &[]).await;
    proxy_store::set_current_container(pool, app, "web-old")
        .await
        .unwrap();
    let Begin::Started(dep) =
        apps::begin_deployment(pool, app, DIGEST_B, "key-rollout-1", Uuid::new_v4())
            .await
            .unwrap()
    else {
        panic!("deploy starts");
    };
    apps::mark_running(pool, dep).await.unwrap();
    let r = Rollout {
        app,
        deployment: dep,
        container: "web-new".into(),
        digest: DIGEST_B.into(),
        percent: 10,
        sticky: true,
    };
    rollout_store::insert(pool, &r).await.unwrap();
    (app, server, r)
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_open_rollout_routes_both_versions_and_blocks_other_deploys() {
    let pool = pool().await;
    let (app, server, _) = open_rollout(&pool).await;
    let host = format!("r{}.example.com", app.simple());
    proxy_store::add_domain(&pool, Uuid::new_v4(), app, &host)
        .await
        .unwrap();
    let domain = proxy_store::list_domains(&pool, app).await.unwrap()[0].id;
    proxy_store::set_verified(&pool, app, domain).await.unwrap();

    let routes = proxy_store::server_routes(&pool, server, &HashMap::new())
        .await
        .unwrap();
    assert_eq!(routes[0].container, "web-old");
    let canary = routes[0].access.canary.clone().expect("a canary");
    assert!(canary.upstream.addr().starts_with("web-new:"));
    assert_eq!((canary.percent, canary.sticky), (10, true));

    assert!(rollout_store::set_percent(&pool, app, 50).await.unwrap());
    let next = apps::begin_deployment(&pool, app, DIGEST_A, "key-rollout-2", Uuid::new_v4())
        .await
        .unwrap();
    assert_eq!(next, Begin::Busy);

    // A panel restart does not fail a deployment that is waiting on its rollout.
    apps::fail_interrupted(&pool).await.unwrap();
    let history = apps::list_deployments(&pool, app, 1).await.unwrap();
    assert_eq!(history[0].status, DeployStatus::Running);

    // Only one of two racing endings gets the row.
    let taken = rollout_store::take(&pool, app).await.unwrap();
    assert_eq!(taken.map(|t| t.percent), Some(50));
    assert_eq!(rollout_store::take(&pool, app).await.unwrap(), None);
    assert!(!rollout_store::set_percent(&pool, app, 5).await.unwrap());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_recovery_deploy_ends_the_rollout_instead_of_waiting_for_it() {
    let pool = pool().await;
    let (app, _, r) = open_rollout(&pool).await;
    let begun =
        apps::begin_recovery_deployment(&pool, app, DIGEST_A, "key-recover-1", Uuid::new_v4())
            .await
            .unwrap();
    assert!(matches!(begun, Begin::Started(_)), "{begun:?}");
    assert_eq!(rollout_store::get(&pool, app).await.unwrap(), None);
    let history = apps::list_deployments(&pool, app, 5).await.unwrap();
    let old = history.iter().find(|d| d.id == r.deployment).unwrap();
    assert_eq!(old.status, DeployStatus::Failed);
    assert_eq!(old.error_code.as_deref(), Some("rollout_aborted"));

    let found = apps::get_deployment(&pool, app, r.deployment)
        .await
        .unwrap();
    assert_eq!(found.map(|d| d.id), Some(r.deployment));
    let other = apps::get_deployment(&pool, Uuid::new_v4(), r.deployment).await;
    assert!(other.unwrap().is_none());
}
