//! The pool limits and the instance lock, against a real Postgres. Set
//! QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-core -- --ignored`. It uses a
//! database of its own, because the lock is per database.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use std::time::Duration;

use qalaa_core::db;
use qalaa_core::secret::Secret;
use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

/// Ends every session on `name` that holds an advisory lock, as a Postgres restart would.
async fn cut(admin: &PgPool, name: &str) -> usize {
    sqlx::query(
        "SELECT pg_terminate_backend(l.pid) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
          WHERE l.locktype = 'advisory' AND d.datname = $1",
    )
    .bind(name)
    .fetch_all(admin)
    .await
    .unwrap()
    .len()
}

async fn held(admin: &PgPool, name: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_database d ON d.oid = l.database
          WHERE l.locktype = 'advisory' AND d.datname = $1)",
    )
    .bind(name)
    .fetch_one(admin)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_lost_instance_lock_is_taken_again() {
    let admin = common::pool().await;
    let timeout: String = sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(&admin)
        .await
        .unwrap();
    assert_eq!(timeout, "1min");

    let name = format!("qalaa_lock_{}", Uuid::new_v4().simple());
    sqlx::query(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let base = std::env::var("QALAA_TEST_DATABASE_URL").unwrap();
    let (server, _) = base.rsplit_once('/').expect("a database in the URL");
    let url = Secret::new(format!("{server}/{name}"));

    let conn = db::lock_instance(&url).await.unwrap().expect("free");
    let every = Duration::from_millis(100);
    let holder = db::hold_instance_lock(&url, conn, every);
    let check = async {
        assert_eq!(cut(&admin, &name).await, 1);
        for _ in 0..100 {
            tokio::time::sleep(every).await;
            if held(&admin, &name).await {
                return;
            }
        }
        panic!("the lock was not taken again");
    };
    tokio::select! {
        () = holder => panic!("nobody else took the lock"),
        () = check => {}
    }

    sqlx::query(AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)")))
        .execute(&admin)
        .await
        .unwrap();
}
