//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. Every test works on rows it creates itself.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{pool, vault};
use qalaa_core::i18n::Locale;
use qalaa_core::monitor::channels::{self, Kind};
use qalaa_core::store;
use uuid::Uuid;

async fn new_user(pool: &sqlx::PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, '!', 'viewer') RETURNING id",
    )
    .bind(format!("u-{}", Uuid::new_v4().simple()))
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_user_language_is_written_once_when_unset_and_replaced_on_request() {
    let pool = pool().await;
    let user = new_user(&pool).await;
    assert_eq!(store::user_language(&pool, user).await.unwrap(), None);

    // The first write wins, and a later "if unset" never overwrites a choice.
    assert!(
        store::set_user_language_if_unset(&pool, user, "en")
            .await
            .unwrap()
    );
    assert!(
        !store::set_user_language_if_unset(&pool, user, "ar")
            .await
            .unwrap()
    );
    assert_eq!(
        store::user_language(&pool, user).await.unwrap().as_deref(),
        Some("en")
    );

    // An explicit choice replaces it.
    assert!(store::set_user_language(&pool, user, "ar").await.unwrap());
    assert_eq!(
        store::user_language(&pool, user).await.unwrap().as_deref(),
        Some("ar")
    );

    // A malformed code is refused by the table, a missing user is not an error.
    assert!(store::set_user_language(&pool, user, "A;b").await.is_err());
    assert!(
        !store::set_user_language(&pool, Uuid::new_v4(), "en")
            .await
            .unwrap()
    );
    assert_eq!(
        store::user_language(&pool, Uuid::new_v4()).await.unwrap(),
        None
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_channel_keeps_the_language_it_was_saved_with() {
    let pool = pool().await;
    let vault = vault();
    // The channel table holds one row per kind and other tests share it: restore it after.
    let before = channels::list_views(&pool).await.unwrap();
    let kind = Kind::Ntfy;
    let secret = "https://ntfy.example.com/qalaa-language-test";

    assert!(
        channels::put(&pool, &vault, kind, Some(secret), "", true, Locale::Ar)
            .await
            .unwrap()
    );
    let view = |views: Vec<channels::ChannelView>| views.into_iter().find(|v| v.kind == kind);
    let saved = view(channels::list_views(&pool).await.unwrap()).unwrap();
    assert_eq!(saved.language, Locale::Ar);

    // Saving again without a new secret changes only what was sent.
    assert!(
        channels::put(&pool, &vault, kind, None, "", true, Locale::En)
            .await
            .unwrap()
    );
    // Only this kind is read back: other test binaries leave rows sealed with their own keys.
    let saved = view(channels::list_views(&pool).await.unwrap()).unwrap();
    assert_eq!(saved.language, Locale::En);

    if before.iter().all(|v| v.kind != kind) {
        channels::delete(&pool, kind).await.unwrap();
    }
}
