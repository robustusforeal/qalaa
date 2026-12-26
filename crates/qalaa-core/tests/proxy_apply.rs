//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{new_app, pool};
use qalaa_core::deploy::{ContainerSpec, HealthTarget};
use qalaa_core::proxy::apply::{Applied, ApplyError, apply, confirm_loaded, restore_applied};
use qalaa_core::proxy::config::{CONFIG_PATH, LOADED_PATH, RouteConfig};
use qalaa_core::proxy::external::{CADDYFILE_PATH, ReverseProxy, render_caddyfile};
use qalaa_core::proxy::store::{self as store, AddDomain};
use qalaa_core::runtime::{Health, Runtime, RuntimeError};
use qalaa_core::stack::store::{self as stack_store, Status};
use sqlx::PgPool;
use uuid::Uuid;

/// A server whose only feature is one file.
#[derive(Default)]
struct FileServer {
    file: Mutex<Option<String>>,
    /// The first read after a write never returns: the connection hangs.
    hang_after_write: AtomicBool,
    /// Read back something else than what was written.
    garble_reads: bool,
    /// Every other path (the file an external proxy reads).
    extra: Mutex<HashMap<String, String>>,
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
    async fn scan(&self, _: &str, _: &str) -> Result<String, RuntimeError> {
        Err(RuntimeError::Command("unsupported".into()))
    }
    async fn restart(&self, _: &str) -> Result<(), RuntimeError> {
        Ok(())
    }
    async fn remove(&self, _: &str) -> Result<(), RuntimeError> {
        Ok(())
    }
    async fn write_file(&self, path: &str, content: &[u8]) -> Result<(), RuntimeError> {
        let text = std::str::from_utf8(content).unwrap();
        if path == CONFIG_PATH {
            self.set(text);
        } else {
            self.extra
                .lock()
                .unwrap()
                .insert(path.to_owned(), text.to_owned());
        }
        Ok(())
    }
    async fn read_file(&self, path: &str) -> Result<Option<String>, RuntimeError> {
        if self.hang_after_write.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let f = if path == CONFIG_PATH {
            self.content()
        } else {
            self.extra.lock().unwrap().get(path).cloned()
        };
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
        ..Default::default()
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

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_caddy_server_gets_a_caddyfile_that_follows_the_routes() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    store::set_current_container(&pool, app, "web-1")
        .await
        .unwrap();
    assert!(
        store::set_server_proxy_mode(&pool, server, ReverseProxy::Caddy, "websecure")
            .await
            .unwrap()
    );
    let rt = FileServer::default();
    let none = HashMap::new();

    // Nothing routed yet: an external proxy still gets an (empty) file to import.
    assert_eq!(
        apply(&pool, &rt, server, &none).await.unwrap(),
        Applied::Written(1)
    );
    let a = verified_domain(&pool, app).await;
    assert_eq!(
        apply(&pool, &rt, server, &none).await.unwrap(),
        Applied::Written(2)
    );
    let caddy = rt
        .extra
        .lock()
        .unwrap()
        .get(CADDYFILE_PATH)
        .cloned()
        .unwrap();
    assert!(caddy.contains(&format!("{a} {{\n\treverse_proxy web-1:8080\n}}")));
    let cfg = RouteConfig::parse(&rt.content().unwrap()).unwrap();
    assert_eq!(caddy, render_caddyfile(&cfg));

    // Unchanged routes leave both files alone; a hand edit of the Caddyfile is repaired.
    assert_eq!(
        apply(&pool, &rt, server, &none).await.unwrap(),
        Applied::Unchanged(2)
    );
    rt.extra
        .lock()
        .unwrap()
        .insert(CADDYFILE_PATH.to_owned(), "tampered".to_owned());
    assert_eq!(
        apply(&pool, &rt, server, &none).await.unwrap(),
        Applied::Written(2)
    );
    assert_eq!(
        rt.extra.lock().unwrap().get(CADDYFILE_PATH).unwrap(),
        &caddy
    );

    // Access rules cannot be enforced by Caddy, so the apply is refused.
    let did = store::list_domains(&pool, app).await.unwrap()[0].id;
    store::set_limits(
        &pool,
        app,
        did,
        Some(qalaa_core::proxy::config::RateLimit { rps: 5, burst: 5 }),
        "",
    )
    .await
    .unwrap();
    assert!(matches!(
        apply(&pool, &rt, server, &none).await.unwrap_err(),
        ApplyError::Unsupported(h) if h == a
    ));
}

/// A proxy from before rollouts writes no answer, and one that rejected the file still
/// names the old one. Both must read as "not loaded".
#[tokio::test]
async fn only_the_proxys_own_answer_counts_as_loaded() {
    let server = FileServer::default();
    let ask = || confirm_loaded(&server, "new", 2, std::time::Duration::ZERO);
    assert!(!ask().await.unwrap());
    server.write_file(LOADED_PATH, b"old").await.unwrap();
    assert!(!ask().await.unwrap());
    server.write_file(LOADED_PATH, b"new\n").await.unwrap();
    assert!(ask().await.unwrap());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_stack_stays_routed_while_it_redeploys_and_after_a_failed_redeploy() {
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    let app = Uuid::new_v4();
    let name = format!("s{}", &app.simple().to_string()[..12]);
    stack_store::create(
        &pool,
        &stack_store::NewStack {
            id: app,
            name: &name,
            server_id: server,
            env_enc: &[],
            compose: "services: {}\n",
        },
    )
    .await
    .unwrap();
    let host = verified_domain(&pool, app).await;
    let domain = store::list_domains(&pool, app).await.unwrap()[0].id;
    stack_store::add_route(&pool, domain, app, "web", 80)
        .await
        .unwrap();
    let routed = async |status| {
        stack_store::set_status(&pool, app, status, None, None)
            .await
            .unwrap();
        let entries = store::server_routes(&pool, server, &HashMap::new())
            .await
            .unwrap();
        entries.iter().any(|e| e.host == host)
    };

    // The first deploy has nothing to serve yet, also when it fails.
    assert!(!routed(Status::Deploying).await);
    assert!(!routed(Status::Failed).await);
    assert!(routed(Status::Running).await);
    assert!(routed(Status::Deploying).await);
    assert!(routed(Status::Failed).await);
    assert!(!routed(Status::Stopped).await);
    assert!(!routed(Status::Deploying).await);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_switch_that_hangs_after_the_write_is_put_back() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    verified_domain(&pool, app).await;
    store::set_current_container(&pool, app, "web-old")
        .await
        .unwrap();
    let rt = FileServer::default();
    apply(&pool, &rt, server, &HashMap::new()).await.unwrap();
    let before = rt.content().unwrap();

    rt.hang_after_write.store(true, Ordering::SeqCst);
    let new = HashMap::from([(app, "web-new".to_owned())]);
    let cut = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        apply(&pool, &rt, server, &new),
    )
    .await;
    assert!(cut.is_err());
    assert!(rt.content().unwrap().contains("web-new"));

    // While the server still hangs nothing is confirmed, so the container must stay.
    let stuck = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        restore_applied(&pool, &rt, server),
    )
    .await;
    assert!(stuck.is_err());
    rt.hang_after_write.store(false, Ordering::SeqCst);
    restore_applied(&pool, &rt, server).await.unwrap();
    assert_eq!(rt.content().unwrap(), before);
}
