//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool};
use qalaa_core::{apps, proxy_store, search};

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn search_matches_names_ignores_case_and_treats_wildcards_literally() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let rec = apps::get_app(&pool, app).await.unwrap().unwrap();
    let host = format!("shop-{}.example.test", &rec.name[4..]);
    proxy_store::add_domain(&pool, uuid::Uuid::new_v4(), app, &host)
        .await
        .unwrap();

    let upper = rec.name.to_uppercase();
    let found = search::apps(&pool, &upper).await.unwrap();
    assert!(found.iter().any(|h| h.id == app), "case-insensitive match");
    assert!(found.len() <= search::LIMIT as usize);

    let by_host = search::domains(&pool, &host[..10]).await.unwrap();
    assert!(
        by_host
            .iter()
            .any(|d| d.app_id == app && d.hostname == host)
    );

    let servers = search::servers(&pool, &rec.name[4..]).await.unwrap();
    assert!(servers.iter().any(|s| s.id == server));

    // A lone percent sign or underscore matches only a literal one, never everything.
    for wild in ["%", "_", "\\"] {
        assert!(
            search::apps(&pool, wild).await.unwrap().is_empty(),
            "{wild}"
        );
        assert!(
            search::servers(&pool, wild).await.unwrap().is_empty(),
            "{wild}"
        );
        assert!(
            search::domains(&pool, wild).await.unwrap().is_empty(),
            "{wild}"
        );
    }
    assert!(search::apps(&pool, "app-%").await.unwrap().is_empty());
}
