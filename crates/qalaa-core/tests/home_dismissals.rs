//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.
//! Tests use ids of their own, so they can run side by side with the others.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool};
use qalaa_core::home::Attention;
use qalaa_core::home::cards::{Problem, problems, visible};
use qalaa_core::home::store::{dismiss, dismissals, load_facts};
use qalaa_core::monitor::store::{insert_samples, server_up};
use sqlx::PgPool;
use uuid::Uuid;

async fn new_user(pool: &PgPool) -> Uuid {
    let name = format!("u{}", Uuid::new_v4().simple());
    sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, 'x', 'viewer') RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The server-down item of this server, if the page would list it.
async fn down_item(pool: &PgPool, server: Uuid, user: Uuid) -> Option<Problem> {
    let facts = load_facts(pool, 1_800_000_000).await.unwrap();
    let hidden = dismissals(pool, user).await.unwrap();
    let id = server.to_string();
    visible(problems(&facts), &hidden)
        .into_iter()
        .find(|p| p.kind == Attention::ServerDown && p.key().ends_with(&id))
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_dismissed_item_comes_back_when_the_problem_changes() {
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    let me = new_user(&pool).await;
    let other = new_user(&pool).await;

    insert_samples(&pool, server, &[server_up(false)])
        .await
        .unwrap();
    let first = down_item(&pool, server, me).await.expect("listed");

    dismiss(&pool, me, &first.key(), &first.fingerprint)
        .await
        .unwrap();
    assert!(
        down_item(&pool, server, me).await.is_none(),
        "hidden for me"
    );
    assert!(
        down_item(&pool, server, other).await.is_some(),
        "another user still sees it"
    );

    // The server comes back and goes down again: a new outage, so the item returns.
    insert_samples(&pool, server, &[server_up(true)])
        .await
        .unwrap();
    insert_samples(&pool, server, &[server_up(false)])
        .await
        .unwrap();
    let again = down_item(&pool, server, me).await.expect("back");
    assert_ne!(again.fingerprint, first.fingerprint);

    // Dismissing the new state replaces the old dismissal.
    dismiss(&pool, me, &again.key(), &again.fingerprint)
        .await
        .unwrap();
    assert!(down_item(&pool, server, me).await.is_none());
    assert_eq!(
        dismissals(&pool, me)
            .await
            .unwrap()
            .keys()
            .filter(|k| k.as_str() == again.key())
            .count(),
        1
    );
}

/// A caller may choose any key, so only a rollback no user asked for counts as automatic.
#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_key_that_looks_automatic_does_not_flag_a_users_deploy() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let listed = |by: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO deployments (id, app_id, digest, status, idempotency_key, requested_by)
                 VALUES ($1, $2, $3, 'succeeded', 'auto-release-' || $1, $4)",
            )
            .bind(Uuid::new_v4())
            .bind(app)
            .bind(format!("sha256:{}", "a".repeat(64)))
            .bind(by)
            .execute(&pool)
            .await
            .unwrap();
            let facts = load_facts(&pool, 1_800_000_000).await.unwrap();
            let id = app.to_string();
            problems(&facts)
                .iter()
                .any(|p| p.kind == Attention::DeployFailed && p.key().ends_with(&id))
        }
    };
    assert!(!listed(Uuid::new_v4()).await);
    assert!(listed(Uuid::nil()).await);
}
