//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::HashMap;
use std::sync::Mutex;

use common::{new_app, pool};
use qalaa_core::deploy::{ContainerSpec, HealthTarget};
use qalaa_core::proxy_apply::{Applied, ApplyError, apply};
use qalaa_core::proxy_config::{CONFIG_PATH, RouteConfig};
use qalaa_core::proxy_store::{self as store, AddDomain};
use qalaa_core::runtime::{Health, Runtime, RuntimeError};
use sqlx::PgPool;
use uuid::Uuid;

/// A server whose only feature is one file.
#[derive(Default)]
struct FileServer {
    file: Mutex<Option<String>>,
    /// Read back something else than what was written.
    garble_reads: bool,
}

impl FileServer {
    fn content(&self) -> Option<String> {
        self.file.lock().unwrap().clone()
    }
    fn set(&self, s: &str) {
        *self.file.lock().unwrap() = Some(s.to_owned());
    }
}

impl Runtime for FileServer {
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
    async fn restart(&self, _: &str) -> Result<(), RuntimeError> {
        Ok(())
    }
    async fn remove(&self, _: &str) -> Result<(), RuntimeError> {
        Ok(())
    }
    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), RuntimeError> {
        assert_eq!(path, CONFIG_PATH);
        self.set(std::str::from_utf8(content).unwrap());
        Ok(())
    }
    async fn read_file(&self, _: &str) -> Result<Option<String>, RuntimeError> {
        let f = self.content();
        Ok(if self.garble_reads {
            f.map(|s| format!("{s} "))
        } else {
            f
        })
    }
}

fn host() -> String {
    format!(
        "h{}.example.com",
        &Uuid::new_v4().simple().to_string()[..12]
    )
}

async fn verified_domain(pool: &PgPool, app: Uuid) -> String {
    let name = host();
    let id = Uuid::new_v4();
    assert_eq!(
        store::add_domain(pool, id, app, &name).await.unwrap(),
        AddDomain::Added
    );
    assert!(store::set_verified(pool, app, id).await.unwrap());
    name
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn apply_writes_verifies_and_is_idempotent() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    store::set_current_container(&pool, app, "web-1")
        .await
        .unwrap();
    let rt = FileServer::default();
    let none = HashMap::new();

    assert_eq!(
        apply(&pool, &rt, server, &none).await.unwrap(),
        Applied::Unchanged(0)
    );
    assert!(
        rt.content().is_none(),
        "nothing routed: the server is left alone"
    );

    let a = verified_domain(&pool, app).await;
    assert_eq!(
        apply(&pool, &rt, server, &none).await.unwrap(),
        Applied::Written(1)
    );
    let cfg = RouteConfig::parse(&rt.content().unwrap()).unwrap();
    assert_eq!((cfg.version, cfg.routes.len()), (1, 1));
    assert_eq!(cfg.routes[0].host.as_str(), a);
    assert_eq!(cfg.routes[0].upstream.addr(), "web-1:8080");

    assert_eq!(
        apply(&pool, &rt, server, &none).await.unwrap(),
        Applied::Unchanged(1)
    );

    verified_domain(&pool, app).await;
    assert_eq!(
        apply(&pool, &rt, server, &none).await.unwrap(),
        Applied::Written(2)
    );
    let latest = store::latest_applied(&pool, server).await.unwrap().unwrap();
    assert_eq!(latest.version, 2);
    assert_eq!(latest.json, rt.content().unwrap());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn drift_is_repaired_with_the_same_version() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    store::set_current_container(&pool, app, "web-1")
        .await
        .unwrap();
    verified_domain(&pool, app).await;
    let rt = FileServer::default();
    let none = HashMap::new();
    apply(&pool, &rt, server, &none).await.unwrap();
    let good = rt.content().unwrap();

    rt.set("tampered by hand");
    assert_eq!(
        apply(&pool, &rt, server, &none).await.unwrap(),
        Applied::Written(1)
    );
    assert_eq!(rt.content().unwrap(), good);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_switching_deploy_routes_to_the_new_container_and_unverified_domains_wait() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    store::set_current_container(&pool, app, "old-1")
        .await
        .unwrap();
    let live = verified_domain(&pool, app).await;
    let pending = host();
    store::add_domain(&pool, Uuid::new_v4(), app, &pending)
        .await
        .unwrap();
    let rt = FileServer::default();

    apply(&pool, &rt, server, &HashMap::new()).await.unwrap();
    let to_new = HashMap::from([(app, "new-2".to_owned())]);
    assert_eq!(
        apply(&pool, &rt, server, &to_new).await.unwrap(),
        Applied::Written(2)
    );
    let text = rt.content().unwrap();
    assert!(
        text.contains(&format!("{live}\",\"upstream\":\"new-2:8080")),
        "{text}"
    );
    assert!(!text.contains("old-1") && !text.contains(&pending));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_failed_readback_restores_the_last_good_file_and_is_not_applied() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    store::set_current_container(&pool, app, "web-1")
        .await
        .unwrap();
    verified_domain(&pool, app).await;
    let ok = FileServer::default();
    apply(&pool, &ok, server, &HashMap::new()).await.unwrap();
    let good = ok.content().unwrap();

    verified_domain(&pool, app).await;
    let bad = FileServer {
        file: Mutex::new(Some(good.clone())),
        garble_reads: true,
    };
    let err = apply(&pool, &bad, server, &HashMap::new())
        .await
        .unwrap_err();
    assert!(matches!(err, ApplyError::Mismatch));
    assert_eq!(bad.content().unwrap(), good, "last good file put back");
    let latest = store::latest_applied(&pool, server).await.unwrap().unwrap();
    assert_eq!(latest.version, 1, "the failed version is not applied");
    assert_eq!(
        store::max_version(&pool, server).await.unwrap(),
        2,
        "its number is not reused"
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_hostname_belongs_to_one_app_and_removal_is_scoped() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let (other, _) = new_app(&pool, &[]).await;
    let name = host();
    let id = Uuid::new_v4();
    assert_eq!(
        store::add_domain(&pool, id, app, &name).await.unwrap(),
        AddDomain::Added
    );
    assert_eq!(
        store::add_domain(&pool, Uuid::new_v4(), other, &name)
            .await
            .unwrap(),
        AddDomain::Duplicate
    );
    assert!(
        !store::remove_domain(&pool, other, id).await.unwrap(),
        "not the owner"
    );
    assert!(store::remove_domain(&pool, app, id).await.unwrap());
    assert!(
        !store::remove_domain(&pool, app, id).await.unwrap(),
        "second removal is a no-op"
    );
    assert!(
        store::add_domain(&pool, Uuid::new_v4(), app, "UPPER.example.com")
            .await
            .is_err(),
        "the database refuses a non-lowercase hostname"
    );
}
