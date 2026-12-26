//! Own test binary on purpose: `fail_interrupted` touches every unfinished deployment,
//! so it must not run next to the other database tests. Binaries run one after another.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{DIGEST_A, DIGEST_B, new_app, pool};
use qalaa_core::apps::{self, Begin, DeployStatus};
use qalaa_core::deploy::reconcile::{self as reconcile, Interrupted, pending};
use qalaa_core::deploy::{AppName, ContainerSpec, HealthTarget};
use qalaa_core::proxy::store as proxy_store;
use qalaa_core::runtime::{Health, Runtime, RuntimeError};
use qalaa_core::stack::store::{self as stack_store, NewStack, Status};
use sqlx::PgPool;
use uuid::Uuid;

/// `fail_interrupted` would also cut off the deploys another test here is running.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_deploy_left_running_by_a_stopped_panel_stops_blocking_the_app() {
    let _alone = ALONE.lock().await;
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
    let _alone = ALONE.lock().await;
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

/// A server that only records what was removed, and can be unreachable.
#[derive(Default)]
struct Server {
    removed: Mutex<Vec<String>>,
    down: AtomicBool,
}

impl Runtime for Server {
    async fn engine_version(&self) -> Result<String, RuntimeError> {
        Ok("t".into())
    }
    async fn pull(&self, _: &str) -> Result<(), RuntimeError> {
        Ok(())
    }
    async fn start(&self, _: &ContainerSpec) -> Result<(), RuntimeError> {
        Ok(())
    }
    async fn health(&self, _: &str, _: &HealthTarget) -> Result<Health, RuntimeError> {
        Ok(Health::Healthy)
    }
    async fn logs(&self, _: &str, _: u32) -> Result<String, RuntimeError> {
        Ok(String::new())
    }
    async fn stop(&self, _: &str) -> Result<(), RuntimeError> {
        Ok(())
    }
    async fn scan(&self, _: &str, _: &str) -> Result<String, RuntimeError> {
        Ok(String::new())
    }
    async fn restart(&self, _: &str) -> Result<(), RuntimeError> {
        Ok(())
    }
    async fn remove(&self, c: &str) -> Result<(), RuntimeError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(RuntimeError::Command("unreachable".into()));
        }
        self.removed.lock().unwrap().push(c.to_owned());
        Ok(())
    }
    async fn write_file(&self, _: &str, _: &[u8]) -> Result<(), RuntimeError> {
        Ok(())
    }
    async fn read_file(&self, _: &str) -> Result<Option<String>, RuntimeError> {
        Ok(None)
    }
}

/// A deploy of `DIGEST_B` over a succeeded `DIGEST_A`, running when the panel stopped.
/// `switched` says whether the proxy had already moved. Returns the two containers.
async fn cut_off(pool: &PgPool, switched: bool) -> (Uuid, Interrupted, String, String) {
    let (app, _) = new_app(pool, &[]).await;
    let name = AppName::parse(&apps::get_app(pool, app).await.unwrap().unwrap().name).unwrap();
    let mut containers = Vec::new();
    for digest in [DIGEST_A, DIGEST_B] {
        let key = Uuid::new_v4().simple().to_string();
        let Begin::Started(id) = apps::begin_deployment(pool, app, digest, &key, Uuid::new_v4())
            .await
            .unwrap()
        else {
            panic!("expected Started");
        };
        apps::mark_running(pool, id).await.unwrap();
        let container = name.container_for(id);
        if digest == DIGEST_A {
            let done = apps::Finish {
                id,
                app,
                digest,
                container: &container,
                error_code: None,
                error: None,
                logs: None,
            };
            assert!(apps::finish_deployment(pool, &done, true).await.unwrap());
        } else if switched {
            proxy_store::set_current_container(pool, app, &container)
                .await
                .unwrap();
        }
        containers.push(container);
    }
    apps::fail_interrupted(pool).await.unwrap();
    let row = pending(pool)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.app == app)
        .unwrap();
    (app, row, containers.remove(0), containers.remove(0))
}

async fn settled(pool: &PgPool, rt: &Server, row: &Interrupted) {
    reconcile::settle(pool, rt, row).await.unwrap();
    assert!(
        !pending(pool)
            .await
            .unwrap()
            .iter()
            .any(|r| r.deployment == row.deployment)
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_cut_off_deploy_that_had_not_switched_loses_its_container() {
    let _alone = ALONE.lock().await;
    let pool = pool().await;
    let (app, row, old, new) = cut_off(&pool, false).await;
    let rt = Server::default();
    rt.down.store(true, Ordering::SeqCst);
    assert!(reconcile::settle(&pool, &rt, &row).await.is_err());
    assert!(pending(&pool).await.unwrap().iter().any(|r| r.app == app));
    rt.down.store(false, Ordering::SeqCst);

    settled(&pool, &rt, &row).await;

    assert_eq!(*rt.removed.lock().unwrap(), [new]);
    let a = apps::get_app(&pool, app).await.unwrap().unwrap();
    assert_eq!(
        (a.current_container, a.pinned_digest),
        (Some(old), DIGEST_A.to_owned())
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_cut_off_deploy_that_had_switched_is_recorded_as_the_running_version() {
    let _alone = ALONE.lock().await;
    let pool = pool().await;
    let (app, row, old, new) = cut_off(&pool, true).await;
    let rt = Server::default();

    settled(&pool, &rt, &row).await;

    assert_eq!(*rt.removed.lock().unwrap(), [old]);
    let a = apps::get_app(&pool, app).await.unwrap().unwrap();
    assert_eq!(
        (a.current_container, a.pinned_digest),
        (Some(new), DIGEST_B.to_owned())
    );
    let latest = &apps::list_deployments(&pool, app, 1).await.unwrap()[0];
    assert_eq!(latest.status, DeployStatus::Succeeded);
}
