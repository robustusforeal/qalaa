//! Own test binary on purpose: `fail_interrupted` touches every unfinished deployment,
//! so it must not run next to the other database tests. Binaries run one after another.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{DIGEST_A, DIGEST_B, new_app, pool};
use qalaa_core::apps::{self, Begin, DeployStatus};
use qalaa_core::stack_store::{self, NewStack, Status};
use uuid::Uuid;

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_deploy_left_running_by_a_stopped_panel_stops_blocking_the_app() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let Begin::Started(id) =
        apps::begin_deployment(&pool, app, DIGEST_A, "key-stale-01", Uuid::new_v4())
            .await
            .unwrap()
    else {
        panic!("expected Started");
    };
    assert!(apps::mark_running(&pool, id).await.unwrap());
    assert_eq!(
        apps::begin_deployment(&pool, app, DIGEST_B, "key-stale-02", Uuid::new_v4())
            .await
            .unwrap(),
        Begin::Busy
    );

    assert!(apps::fail_interrupted(&pool).await.unwrap() >= 1);

    let rows = apps::list_deployments(&pool, app, 10).await.unwrap();
    assert_eq!(rows[0].status, DeployStatus::Failed);
    assert_eq!(rows[0].error_code.as_deref(), Some("interrupted"));
    assert!(matches!(
        apps::begin_deployment(&pool, app, DIGEST_B, "key-stale-02", Uuid::new_v4())
            .await
            .unwrap(),
        Begin::Started(_)
    ));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_stack_left_deploying_by_a_stopped_panel_is_failed_as_interrupted() {
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    let id = Uuid::new_v4();
    stack_store::create(
        &pool,
        &NewStack {
            id,
            name: &format!("s{}", &id.simple().to_string()[..12]),
            server_id: server,
            env_enc: &[],
            compose: "services: {}\n",
        },
    )
    .await
    .unwrap();
    assert!(stack_store::begin_deploy(&pool, id).await.unwrap());

    assert!(stack_store::fail_interrupted(&pool).await.unwrap() >= 1);

    let row = stack_store::get(&pool, id).await.unwrap().unwrap();
    assert_eq!(row.status, Status::Failed);
    assert_eq!(row.error_code.as_deref(), Some("interrupted"));
    assert!(stack_store::begin_deploy(&pool, id).await.unwrap());
}
