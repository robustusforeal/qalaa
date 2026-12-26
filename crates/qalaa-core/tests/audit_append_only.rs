//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use qalaa_core::audit::{AuditEvent, Outcome, append};
use qalaa_core::role::Role;

async fn pool() -> sqlx::PgPool {
    qalaa_core::db::test_pool().await
}

fn event() -> AuditEvent {
    AuditEvent {
        actor_kind: "system",
        actor_id: "test".into(),
        actor_role: Some(Role::Owner),
        action: "test.append".into(),
        resource: "audit_log".into(),
        outcome: Outcome::Success,
        detail: serde_json::json!({}),
    }
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn audit_log_rejects_update_and_delete() {
    let pool = pool().await;
    let id = append(&pool, &event()).await.expect("insert works");

    let upd = sqlx::query("UPDATE audit_log SET action = 'tampered' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;
    assert!(upd.is_err(), "UPDATE must be rejected");
    assert!(upd.unwrap_err().to_string().contains("append-only"));

    let del = sqlx::query("DELETE FROM audit_log WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await;
    assert!(del.is_err(), "DELETE must be rejected");

    let trunc = sqlx::query("TRUNCATE audit_log").execute(&pool).await;
    assert!(trunc.is_err(), "TRUNCATE must be rejected");
}
