#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Runs `docs/sql/restricted-role.sql` as written (with a unique role name) and checks what
//! the panel can and cannot do as that role. Needs Postgres and a superuser test URL.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::{apps, db, secret::Secret};
use qalaa_web::web::{AppState, Config, app};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const SCRIPT: &str = include_str!("../../../docs/sql/restricted-role.sql");
const NARROW: &str = include_str!("../../qalaa-core/migrations/0073_audit_export_grants.sql");

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_restricted_role_runs_the_panel_but_cannot_touch_the_audit_log() {
    let url =
        std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL must be set");
    let owner = db::connect(&Secret::new(url.clone()))
        .await
        .expect("connect");
    db::migrate(&owner).await.expect("migrate");
    let role = format!("qalaa_app_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let password = Uuid::new_v4().simple().to_string();
    let script = SCRIPT
        .replace("qalaa_app", &role)
        .replace("CHANGE_ME", &password);
    sqlx::raw_sql(sqlx::AssertSqlSafe(script))
        .execute(&owner)
        .await
        .expect("the script runs");

    let rest = url.split_once('@').expect("user@host url").1;
    let restricted = db::connect(&Secret::new(format!("postgres://{role}:{password}@{rest}")))
        .await
        .expect("the role signs in");

    // What the panel does at start, and a page that reads the database.
    apps::fail_interrupted(&restricted)
        .await
        .expect("stale deploys");
    let vault =
        SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap()).unwrap();
    let state = AppState::new(restricted.clone(), vault, Config::default());
    state.load_appearance().await.expect("appearance");
    let page = app(state)
        .oneshot(Request::get("/login").body(Body::empty()).unwrap())
        .await
        .unwrap();
    // The sign-in form, or the redirect to first-run setup on an empty database.
    assert!(
        [StatusCode::OK, StatusCode::SEE_OTHER].contains(&page.status()),
        "{}",
        page.status()
    );

    sqlx::query(
        "INSERT INTO audit_log (actor_kind, actor_id, action, resource, outcome) \
         VALUES ('system', 'test', 'role.check', 'test', 'success')",
    )
    .execute(&restricted)
    .await
    .expect("appends");
    sqlx::query("SELECT audit_prune_exported(365)")
        .execute(&restricted)
        .await
        .expect("the one delete path");
    let id = record_and_verify(&restricted).await;

    // An install where an older script gave the role everything is narrowed by the migration.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "GRANT INSERT, UPDATE, DELETE ON audit_exports TO {role}"
    )))
    .execute(&owner)
    .await
    .expect("the old grant");
    let other = rerun_migration_beside_another_role(&owner, &role).await;

    for refused in [
        "UPDATE audit_exports SET last_id = last_id",
        "DELETE FROM audit_exports",
        "INSERT INTO audit_exports (verified_at) VALUES (now())",
        "UPDATE audit_log SET action = 'x'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
        "DROP TRIGGER audit_log_no_update_delete ON audit_log",
        "ALTER TABLE audit_log DISABLE TRIGGER ALL",
        "CREATE TABLE sneaky (x int)",
    ] {
        let error = sqlx::query(refused)
            .execute(&restricted)
            .await
            .expect_err(refused);
        let code = error
            .as_database_error()
            .and_then(|e| e.code())
            .map(std::borrow::Cow::into_owned);
        assert_eq!(code.as_deref(), Some("42501"), "{refused}: {error}");
    }

    restricted.close().await;
    sqlx::query("DELETE FROM audit_exports WHERE id = $1")
        .bind(id)
        .execute(&owner)
        .await
        .expect("removes the test export");
    for cleanup in [
        format!("DROP OWNED BY {role}, {other}"),
        format!("DROP ROLE {role}, {other}"),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(cleanup))
            .execute(&owner)
            .await
            .expect("cleanup");
    }
}

/// The panel's own two writes to the export records. Ids far past any real row, and removed
/// again by the caller: the table is shared with other tests.
async fn record_and_verify(restricted: &PgPool) -> i64 {
    let last: i64 = 9_000_000_000 + i64::from(std::process::id());
    let export = qalaa_core::backup::records::NewExport {
        first_id: last,
        last_id: last,
        rows: 1,
        object_key: "role-check",
        file_sha256: &"a".repeat(64),
        prev_sha256: &"0".repeat(64),
        stored_size: 1,
        stored_sha256: &"b".repeat(64),
    };
    let id = qalaa_core::backup::records::record_export(restricted, &export)
        .await
        .expect("records an export");
    qalaa_core::backup::records::mark_export_verified(restricted, id)
        .await
        .expect("marks it verified");
    id
}

/// Runs migration 0073 again, with a second role beside the panel one. Returns its name.
async fn rerun_migration_beside_another_role(owner: &PgPool, role: &str) -> String {
    // A role that is not a panel role keeps what its owner gave it.
    let other = format!("{role}_other");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE {other}; GRANT DELETE ON audit_exports TO {other}; \
         GRANT INSERT ON audit_log TO {other}"
    )))
    .execute(owner)
    .await
    .expect("another role");
    sqlx::raw_sql(NARROW)
        .execute(owner)
        .await
        .expect("the migration runs again");
    let kept: bool =
        sqlx::query_scalar("SELECT has_table_privilege($1, 'audit_exports', 'DELETE')")
            .bind(&other)
            .fetch_one(owner)
            .await
            .expect("reads the grant");
    assert!(kept, "the migration leaves other roles alone");
    other
}
