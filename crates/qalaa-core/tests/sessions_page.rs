//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::pool;
use qalaa_core::auth::token::random_bytes;
use qalaa_core::store::{self, SessionItem, Stage};
use sqlx::PgPool;
use uuid::Uuid;

const IDLE: f64 = 900.0;
const ABSOLUTE: f64 = 3600.0;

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

async fn new_session(pool: &PgPool, user: Uuid, stage: Stage) -> [u8; 32] {
    let id = random_bytes::<32>().unwrap();
    store::create_session(pool, &id, user, stage, "csrf")
        .await
        .unwrap();
    id
}

async fn list(pool: &PgPool, user: Uuid, current: &[u8]) -> Vec<SessionItem> {
    store::list_user_sessions(pool, user, current, IDLE, ABSOLUTE)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_user_sees_and_ends_only_their_own_sessions() {
    let pool = pool().await;
    let (me, other) = (new_user(&pool).await, new_user(&pool).await);
    let mine_now = new_session(&pool, me, Stage::Full).await;
    let mine_old = new_session(&pool, me, Stage::Full).await;
    let _half = new_session(&pool, me, Stage::PasswordOk).await;
    let theirs = new_session(&pool, other, Stage::Full).await;

    let items = list(&pool, me, &mine_now).await;
    assert_eq!(items.len(), 2, "half-authenticated rows are not listed");
    assert_eq!(items.iter().filter(|i| i.current).count(), 1);
    let old = items.iter().find(|i| !i.current).unwrap().handle.clone();
    let foreign = list(&pool, other, &theirs).await[0].handle.clone();

    // A foreign handle, an unknown one and a malformed one all look the same: nothing ends.
    for h in [foreign.as_str(), "0000000000000000", "not-a-handle"] {
        assert!(
            !store::revoke_user_session(&pool, me, h, &mine_now)
                .await
                .unwrap()
        );
    }
    assert_eq!(list(&pool, other, &theirs).await.len(), 1);

    // The current session cannot be ended through its handle.
    let current = items.iter().find(|i| i.current).unwrap().handle.clone();
    assert!(
        !store::revoke_user_session(&pool, me, &current, &mine_now)
            .await
            .unwrap()
    );

    assert!(
        store::revoke_user_session(&pool, me, &old, &mine_now)
            .await
            .unwrap()
    );
    assert!(
        !store::revoke_user_session(&pool, me, &old, &mine_now)
            .await
            .unwrap()
    );
    assert_eq!(list(&pool, me, &mine_now).await.len(), 1);
    let _ = mine_old;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn ending_all_others_keeps_the_current_session_and_other_users() {
    let pool = pool().await;
    let (me, other) = (new_user(&pool).await, new_user(&pool).await);
    let now = new_session(&pool, me, Stage::Full).await;
    new_session(&pool, me, Stage::Full).await;
    new_session(&pool, me, Stage::Full).await;
    let theirs = new_session(&pool, other, Stage::Full).await;

    assert_eq!(
        store::revoke_other_sessions(&pool, me, &now).await.unwrap(),
        2
    );
    let left = list(&pool, me, &now).await;
    assert_eq!(left.len(), 1);
    assert!(left[0].current);
    assert_eq!(list(&pool, other, &theirs).await.len(), 1);
}
