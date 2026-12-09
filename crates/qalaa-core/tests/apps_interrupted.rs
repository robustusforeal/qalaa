//! Own test binary on purpose: `fail_interrupted` touches every unfinished deployment,
//! so it must not run next to the other database tests. Binaries run one after another.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{DIGEST_A, DIGEST_B, new_app, pool};
use qalaa_core::apps::{self, Begin, DeployStatus};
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
