//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool};
use qalaa_core::auth::scope::AppScope;
use qalaa_core::auth::token::hash_token;
use qalaa_core::role::Role;
use qalaa_core::store::{self, Stage};
use qalaa_core::{api_token, search};
use sqlx::PgPool;
use uuid::Uuid;

async fn new_user(pool: &PgPool, role: Role) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, '!', $2) RETURNING id",
    )
    .bind(format!("u-{}", Uuid::new_v4().simple()))
    .bind(role.as_str())
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn session_scope(pool: &PgPool, user: Uuid) -> Option<AppScope> {
    let id = hash_token(&Uuid::new_v4().to_string());
    store::create_session(pool, &id, user, Stage::Full, "csrf")
        .await
        .unwrap();
    store::touch_session(pool, &id, 3600.0, 3600.0)
        .await
        .unwrap()
        .map(|i| i.scope)
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_existing_user_has_no_limit_and_a_limit_follows_session_and_token() {
    let pool = pool().await;
    let (mine, _) = new_app(&pool, &[]).await;
    let (other, _) = new_app(&pool, &[]).await;
    let user = new_user(&pool, Role::Admin).await;
    let g = api_token::generate().unwrap();
    api_token::create(&pool, user, "ci", Role::Admin, &g, None)
        .await
        .unwrap()
        .unwrap();

    // Nobody loses access by the migration: a user without a limit reaches everything.
    assert_eq!(session_scope(&pool, user).await, Some(AppScope::Unlimited));
    let t = api_token::find_for_auth(&pool, &g.hash)
        .await
        .unwrap()
        .unwrap();
    assert!(t.scope.allows(other));

    // A session opened before the limit must not survive it.
    let old = hash_token(&Uuid::new_v4().to_string());
    store::create_session(&pool, &old, user, Stage::Full, "csrf")
        .await
        .unwrap();
    assert!(
        store::touch_session(&pool, &old, 3600.0, 3600.0)
            .await
            .unwrap()
            .is_some()
    );

    // The limit is read fresh: the token obeys it at once, and the sessions are ended.
    let limit = AppScope::Only(vec![mine]);
    assert!(store::set_app_scope(&pool, user, &limit).await.unwrap());
    let t = api_token::find_for_auth(&pool, &g.hash)
        .await
        .unwrap()
        .unwrap();
    assert!(t.scope.allows(mine) && !t.scope.allows(other));
    assert!(
        store::touch_session(&pool, &old, 3600.0, 3600.0)
            .await
            .unwrap()
            .is_none(),
        "the old session ended"
    );
    assert_eq!(session_scope(&pool, user).await, Some(limit.clone()));
    let listed = store::list_users(&pool).await.unwrap();
    assert_eq!(listed.iter().find(|u| u.id == user).unwrap().scope, limit);

    // Search answers only the chosen app.
    let hits = search::apps(&pool, "app-", limit.ids()).await.unwrap();
    assert!(hits.iter().all(|h| h.id == mine));

    // Lifting the limit gives the old behaviour back.
    assert!(
        store::set_app_scope(&pool, user, &AppScope::Unlimited)
            .await
            .unwrap()
    );
    let t = api_token::find_for_auth(&pool, &g.hash)
        .await
        .unwrap()
        .unwrap();
    assert!(t.scope.allows(other));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_owner_and_unknown_users_cannot_be_limited() {
    let pool = pool().await;
    // There is at most one owner, and other tests may have made it already.
    let existing: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE role = 'owner'")
        .fetch_optional(&pool)
        .await
        .unwrap();
    let owner = match existing {
        Some(id) => id,
        None => new_user(&pool, Role::Owner).await,
    };
    let limit = AppScope::Only(Vec::new());
    assert!(!store::set_app_scope(&pool, owner, &limit).await.unwrap());
    assert_eq!(session_scope(&pool, owner).await, Some(AppScope::Unlimited));
    assert!(
        !store::set_app_scope(&pool, Uuid::new_v4(), &limit)
            .await
            .unwrap()
    );
}
