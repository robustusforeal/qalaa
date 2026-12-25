#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Runs `docs/sql/restricted-role.sql` as written (with a unique role name) and checks what
//! the panel can and cannot do as that role. Needs Postgres and a superuser test URL.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::{apps, db, secret::Secret};
use qalaa_web::web::{AppState, Config, app, load_appearance};
use tower::ServiceExt;
use uuid::Uuid;

const SCRIPT: &str = include_str!("../../../docs/sql/restricted-role.sql");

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
    load_appearance(&restricted).await.expect("appearance");
    apps::fail_interrupted(&restricted)
        .await
        .expect("stale deploys");
    let vault =
        SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap()).unwrap();
    let state = AppState::new(restricted.clone(), vault, Config::default());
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
    for refused in [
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
    for cleanup in [format!("DROP OWNED BY {role}"), format!("DROP ROLE {role}")] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(cleanup))
            .execute(&owner)
            .await
            .expect("cleanup");
    }
}
