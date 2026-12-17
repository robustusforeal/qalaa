//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. The database is shared with other tests, whose
//! rows are sealed under other keys, so every run is scoped to the rows this test made.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{drop_server, new_app, pool, vault};
use qalaa_core::apps;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::rotate::{ACTION, Count, Mode, RotateError, Scope, rotate};
use sqlx::PgPool;
use uuid::Uuid;

fn fresh_key() -> SecretBox {
    SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap()).unwrap()
}

async fn env_enc(pool: &PgPool, app: Uuid) -> Vec<u8> {
    sqlx::query_scalar("SELECT env_enc FROM apps WHERE id = $1")
        .bind(app)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn rotations_logged(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1")
        .bind(ACTION)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn env_row(counts: &[Count]) -> &Count {
    counts.iter().find(|c| c.name == "apps.env_enc").unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn rotation_moves_a_row_to_the_new_key_and_can_be_repeated() {
    let (pool, old) = (pool().await, vault());
    let new = fresh_key();
    let env = vec![("TOKEN".to_owned(), "hunter2".to_owned())];
    let (app, server) = new_app(&pool, &env).await;
    let keys = [app.to_string()];
    let before = env_enc(&pool, app).await;
    let logged = rotations_logged(&pool).await;

    // A check opens and counts, and writes neither the row nor an audit row.
    let counts = rotate(&pool, &old, &new, Mode::Check, Scope::Only(&keys))
        .await
        .unwrap();
    assert_eq!((env_row(&counts).rotated, env_row(&counts).failed), (1, 0));
    assert_eq!(env_enc(&pool, app).await, before);
    assert_eq!(rotations_logged(&pool).await, logged);

    // The run re-seals it: the new key alone opens it, the old key opens nothing.
    let counts = rotate(&pool, &old, &new, Mode::Rotate, Scope::Only(&keys))
        .await
        .unwrap();
    assert_eq!(env_row(&counts).rotated, 1);
    let after = env_enc(&pool, app).await;
    assert_ne!(after, before);
    assert_eq!(apps::open_env(&new, app, &after).unwrap(), env);
    assert!(apps::open_env(&old, app, &after).is_err());
    assert!(rotations_logged(&pool).await > logged);

    // A run that is repeated finds the row already moved and changes nothing.
    let counts = rotate(&pool, &old, &new, Mode::Rotate, Scope::Only(&keys))
        .await
        .unwrap();
    assert_eq!((env_row(&counts).rotated, env_row(&counts).current), (0, 1));
    assert_eq!(env_enc(&pool, app).await, after);

    drop_server(&pool, server).await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_row_that_opens_with_neither_key_stops_the_run_and_changes_nothing() {
    let (pool, old) = (pool().await, vault());
    let (app, server) = new_app(&pool, &[("A".to_owned(), "b".to_owned())]).await;
    let keys = [app.to_string()];
    let before = env_enc(&pool, app).await;

    let (wrong, new) = (fresh_key(), fresh_key());
    for mode in [Mode::Check, Mode::Rotate] {
        let err = rotate(&pool, &wrong, &new, mode, Scope::Only(&keys))
            .await
            .unwrap_err();
        let RotateError::Unreadable(what) = err else {
            panic!("expected Unreadable");
        };
        assert!(what.contains("apps.env_enc"), "{what}");
        assert!(!what.contains("hunter2"));
    }
    assert_eq!(env_enc(&pool, app).await, before);
    assert!(apps::open_env(&old, app, &before).is_ok());

    drop_server(&pool, server).await;
}
