//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core --test demo_seed -- --ignored`. CI does this with a service
//! container. One test only: the seed wipes the panel's tables, so it must not share a
//! run with another test of this binary.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{pool, vault};
use qalaa_core::demo::{content, seed, tasks};
use qalaa_core::home::cards as home_cards;
use qalaa_core::home::store as home_store;
use sqlx::PgPool;

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_seed_fills_the_demo_and_can_run_again() {
    let pool = pool().await;
    let vault = vault();
    let now = qalaa_core::clock::now_secs();

    let first = seed::seed(&pool, &vault, now).await.unwrap();
    assert_eq!(first.servers, 12);
    assert_eq!(first.apps, 15);
    assert_eq!(count(&pool, "SELECT count(*) FROM servers").await, 12);
    assert_eq!(count(&pool, "SELECT count(*) FROM apps").await, 15);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM managed_databases").await,
        3
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM backup_targets").await,
        12
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM alert_channels").await, 3);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM servers WHERE host NOT LIKE '%.demo.invalid'"
        )
        .await,
        0
    );
    // Every server has a successful backup, so no row of the servers table says "Never".
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM servers s WHERE NOT EXISTS (SELECT 1 FROM backup_targets t
               JOIN backups b ON b.target_id = t.id
              WHERE t.server_id = s.id AND b.status = 'succeeded')"
        )
        .await,
        0
    );
    assert_eq!(
        count(&pool, "SELECT count(*) FROM alert_state WHERE firing").await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM deployments WHERE status = 'running'"
        )
        .await,
        1
    );
    assert!(count(&pool, "SELECT count(*) FROM audit_log").await >= 100);

    // The home page has one to three things that need attention, and 30 days of uptime.
    let facts = home_store::load_facts(&pool, now).await.unwrap();
    let items = home_cards::problems(&facts);
    assert!((1..=3).contains(&items.len()), "{} items", items.len());
    let uptime = facts.uptime_pct.expect("30 days of uptime");
    assert!(uptime > 95.0 && uptime <= 100.0, "{uptime}");
    assert_eq!(
        facts.servers.iter().filter(|s| s.up == Some(true)).count(),
        12
    );

    // A live minute adds samples for every server.
    let before = count(&pool, "SELECT count(*) FROM metrics").await;
    tasks::tick(&pool, now + 60).await.unwrap();
    assert!(count(&pool, "SELECT count(*) FROM metrics").await > before);

    // Seeding again gives the same counts, not doubled ones.
    let second = seed::seed(&pool, &vault, now + 120).await.unwrap();
    assert_eq!(second.servers, first.servers);
    assert_eq!(second.apps, first.apps);
    // The hourly anchor moves with the clock, so only the stored rows must match the report.
    assert_eq!(
        count(&pool, "SELECT count(*) FROM backups").await,
        second.backups as i64
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM servers").await, 12);
    assert_eq!(count(&pool, "SELECT count(*) FROM apps").await, 15);
    assert_eq!(count(&pool, "SELECT count(*) FROM audit_log").await, 120);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM users WHERE username = 'demo'").await,
        1
    );
    assert!(content::SERVERS.iter().all(|s| !s.name.is_empty()));
}
