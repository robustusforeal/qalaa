//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{DIGEST_A, new_app, pool, vault};
use qalaa_core::apps::adopt::{AdoptOutcome, adopt_app};
use qalaa_core::apps::{self, NewApp};
use uuid::Uuid;

fn new<'a>(id: Uuid, server: Uuid, sealed: &'a [u8]) -> NewApp<'a> {
    NewApp {
        id,
        name: "ignored",
        server_id: server,
        image_repo: "ghcr.io/acme/web",
        digest: DIGEST_A,
        port: 8080,
        health_path: "/",
        env_enc: sealed,
    }
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn adoption_registers_the_container_with_an_empty_env_and_a_name_from_it() {
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    let id = Uuid::new_v4();
    let sealed = apps::seal_env(&vault(), id, &[]).unwrap();
    let container = format!("Legacy_{}", &id.simple().to_string()[..8]);
    let out = adopt_app(&pool, &new(id, server, &sealed), &container)
        .await
        .unwrap();
    let AdoptOutcome::Adopted(name) = out else {
        panic!("expected Adopted, got {out:?}");
    };
    assert!(name.starts_with("legacy-"));
    let rec = apps::get_app(&pool, id).await.unwrap().unwrap();
    assert_eq!(rec.current_container.as_deref(), Some(container.as_str()));
    assert_eq!(rec.image_repo, "ghcr.io/acme/web");
    assert_eq!(rec.pinned_digest, DIGEST_A);
    assert_eq!(rec.internal_port, 8080);
    assert!(
        apps::open_env(&vault(), id, &rec.env_enc)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_same_container_cannot_be_adopted_twice() {
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    let container = format!("twice-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let first = Uuid::new_v4();
    let sealed = apps::seal_env(&vault(), first, &[]).unwrap();
    let out = adopt_app(&pool, &new(first, server, &sealed), &container)
        .await
        .unwrap();
    assert!(matches!(out, AdoptOutcome::Adopted(_)));
    let second = Uuid::new_v4();
    let out = adopt_app(&pool, &new(second, server, &sealed), &container)
        .await
        .unwrap();
    assert_eq!(out, AdoptOutcome::AlreadyAdopted);
    assert!(apps::get_app(&pool, second).await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_taken_name_gets_a_suffix_and_an_unknown_server_is_refused() {
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    let tag = &Uuid::new_v4().simple().to_string()[..8];
    let plain = format!("same{tag}");
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    let sealed = apps::seal_env(&vault(), a, &[]).unwrap();
    // The same container name on the same server is refused, so use two names that
    // derive to one app name.
    let first = adopt_app(&pool, &new(a, server, &sealed), &plain)
        .await
        .unwrap();
    let AdoptOutcome::Adopted(n1) = first else {
        panic!("first adoption failed");
    };
    let upper = plain.to_uppercase();
    let second = adopt_app(&pool, &new(b, server, &sealed), &upper)
        .await
        .unwrap();
    let AdoptOutcome::Adopted(n2) = second else {
        panic!("second adoption failed: {second:?}");
    };
    assert_ne!(n1, n2);
    let none = adopt_app(&pool, &new(Uuid::new_v4(), Uuid::new_v4(), &sealed), "x1")
        .await
        .unwrap();
    assert_eq!(none, AdoptOutcome::NoServer);
}
