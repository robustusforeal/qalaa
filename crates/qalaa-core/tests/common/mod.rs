#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]
//! Shared helpers for the tests that need a real Postgres (QALAA_TEST_DATABASE_URL).

use qalaa_core::apps::{self, CreateOutcome, NewApp};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::store::{self, ServerRecord};
use qalaa_core::{db, secret::Secret};
use sqlx::PgPool;
use uuid::Uuid;

pub const DIGEST_A: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const DIGEST_B: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

pub async fn pool() -> PgPool {
    let url =
        std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL must be set");
    let pool = db::connect(&Secret::new(url)).await.expect("connect");
    db::migrate(&pool).await.expect("migrate");
    pool
}

pub fn vault() -> SecretBox {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    SecretBox::from_key_bytes(
        KEY.get_or_init(|| qalaa_core::auth::token::random_bytes::<32>().unwrap()),
    )
    .unwrap()
}

/// A fresh server with a unique name, so tests never collide. Returns its id.
pub async fn new_server(pool: &PgPool) -> Uuid {
    new_server_tagged(pool, &Uuid::new_v4().simple().to_string()).await
}

/// Like new_server, with the tag in its name, so a test can find it from the app's name.
pub async fn new_server_tagged(pool: &PgPool, tag: &str) -> Uuid {
    let server = ServerRecord {
        id: Uuid::nil(),
        name: format!("srv-{tag}"),
        host: "203.0.113.7".into(),
        port: 22,
        ssh_user: "deploy".into(),
        ssh_key_path: "/k".into(),
        host_key_fingerprint: "SHA256:test".into(),
    };
    assert!(store::add_server(pool, &server).await.unwrap());
    store::list_server_records(pool)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == server.name)
        .unwrap()
        .id
}

/// A fresh server and app with unique names, so tests never collide.
pub async fn new_app(pool: &PgPool, env: &[(String, String)]) -> (Uuid, Uuid) {
    let tag = Uuid::new_v4().simple().to_string();
    let server_id = new_server_tagged(pool, &tag).await;
    let id = Uuid::new_v4();
    let sealed = apps::seal_env(&vault(), id, env).unwrap();
    let name = format!("app-{}", &tag[..12]);
    let out = apps::create_app(
        pool,
        &NewApp {
            id,
            name: &name,
            server_id,
            image_repo: "ghcr.io/acme/web",
            digest: DIGEST_A,
            port: 8080,
            health_path: "/healthz",
            env_enc: &sealed,
        },
    )
    .await
    .unwrap();
    assert_eq!(out, CreateOutcome::Created);
    (id, server_id)
}

/// Removes a test server and every app on it, so a run leaves no rows behind.
pub async fn drop_server(pool: &PgPool, server: Uuid) {
    sqlx::query("DELETE FROM apps WHERE server_id = $1")
        .bind(server)
        .execute(pool)
        .await
        .unwrap();
    assert!(store::remove_server(pool, server).await.unwrap());
}
