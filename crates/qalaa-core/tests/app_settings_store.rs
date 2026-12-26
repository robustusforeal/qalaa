//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. Covers the SQL of `health_store` and
//! `app_ops_store`; every row is one the test made, and it is removed at the end.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{drop_server, new_app, pool};
use qalaa_core::apps::ops_store::{self as app_ops_store, Limits, MaintenanceRow};
use qalaa_core::deploy::Expect;
use qalaa_core::status::health_store::{self as health_store, HealthSettings};
use uuid::Uuid;

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn health_settings_default_save_replace_and_unknown_app() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;

    // What the migration defaults give, plus the path the app was created with.
    let defaults = health_store::get(&pool, app).await.unwrap().unwrap();
    assert_eq!(
        defaults,
        HealthSettings {
            enabled: true,
            path: "/healthz".into(),
            expect: Expect::Ok2xx3xx,
            timeout_secs: 60,
        }
    );

    let first = HealthSettings {
        enabled: false,
        path: "/ready".into(),
        expect: Expect::Ok2xx,
        timeout_secs: 120,
    };
    assert!(health_store::save(&pool, app, &first).await.unwrap());
    assert_eq!(health_store::get(&pool, app).await.unwrap(), Some(first));

    // A second save replaces the first in full.
    let second = HealthSettings {
        enabled: true,
        path: "/up".into(),
        expect: Expect::Ok2xx3xx,
        timeout_secs: 30,
    };
    assert!(health_store::save(&pool, app, &second).await.unwrap());
    assert_eq!(health_store::get(&pool, app).await.unwrap(), Some(second));

    // An id that is no app: nothing is saved and nothing is read.
    let missing = Uuid::new_v4();
    assert!(!health_store::save(&pool, missing, &defaults).await.unwrap());
    assert_eq!(health_store::get(&pool, missing).await.unwrap(), None);

    drop_server(&pool, server).await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn limits_and_maintenance_are_saved_per_app() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let (other, other_server) = new_app(&pool, &[]).await;

    // Nothing set yet: no limit, not in maintenance.
    assert_eq!(
        app_ops_store::get_limits(&pool, app).await.unwrap(),
        Some(Limits::default())
    );
    assert_eq!(
        app_ops_store::get_maintenance(&pool, app).await.unwrap(),
        Some(MaintenanceRow::default())
    );

    let limits = Limits {
        memory: "512m".into(),
        cpus: "0.5".into(),
    };
    assert!(
        app_ops_store::set_limits(&pool, app, &limits)
            .await
            .unwrap()
    );
    assert_eq!(
        app_ops_store::get_limits(&pool, app).await.unwrap(),
        Some(limits)
    );

    let on = MaintenanceRow {
        on: true,
        message: "Back soon".into(),
        allow: "203.0.113.0/24\n198.51.100.7".into(),
    };
    assert!(
        app_ops_store::set_maintenance(&pool, app, &on)
            .await
            .unwrap()
    );
    assert_eq!(
        app_ops_store::get_maintenance(&pool, app).await.unwrap(),
        Some(on)
    );

    // The other app saw none of it.
    assert_eq!(
        app_ops_store::get_limits(&pool, other).await.unwrap(),
        Some(Limits::default())
    );
    assert_eq!(
        app_ops_store::get_maintenance(&pool, other).await.unwrap(),
        Some(MaintenanceRow::default())
    );

    // Maintenance without a message, then clearing the limits.
    let bare = MaintenanceRow {
        on: true,
        ..MaintenanceRow::default()
    };
    assert!(
        app_ops_store::set_maintenance(&pool, app, &bare)
            .await
            .unwrap()
    );
    assert_eq!(
        app_ops_store::get_maintenance(&pool, app).await.unwrap(),
        Some(bare)
    );
    assert!(
        app_ops_store::set_limits(&pool, app, &Limits::default())
            .await
            .unwrap()
    );
    assert_eq!(
        app_ops_store::get_limits(&pool, app).await.unwrap(),
        Some(Limits::default())
    );

    // An id that is no app.
    let missing = Uuid::new_v4();
    assert!(
        !app_ops_store::set_limits(&pool, missing, &Limits::default())
            .await
            .unwrap()
    );
    assert!(
        !app_ops_store::set_maintenance(&pool, missing, &on_message("x"))
            .await
            .unwrap()
    );
    assert_eq!(
        app_ops_store::get_limits(&pool, missing).await.unwrap(),
        None
    );
    assert_eq!(
        app_ops_store::get_maintenance(&pool, missing)
            .await
            .unwrap(),
        None
    );

    drop_server(&pool, server).await;
    drop_server(&pool, other_server).await;
}

fn on_message(message: &str) -> MaintenanceRow {
    MaintenanceRow {
        on: true,
        message: message.into(),
        allow: String::new(),
    }
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_monitor_asks_over_http_only_apps_with_health_checks_that_are_not_databases() {
    let pool = pool().await;
    let (checked, s1) = new_app(&pool, &[]).await;
    let (off, s2) = new_app(&pool, &[]).await;
    let (database, s3) = new_app(&pool, &[]).await;
    let mut settings = health_store::get(&pool, off).await.unwrap().unwrap();
    settings.enabled = false;
    assert!(health_store::save(&pool, off, &settings).await.unwrap());
    sqlx::query(
        "INSERT INTO managed_databases (app_id, engine, container) VALUES ($1, 'postgres', $2)",
    )
    .bind(database)
    .bind(format!("db-{database}"))
    .execute(&pool)
    .await
    .unwrap();

    let e = health_store::probe_expectations(&pool).await.unwrap();
    assert_eq!(e.get(&checked), Some(&Some(Expect::Ok2xx3xx)));
    assert_eq!(e.get(&off), Some(&None));
    assert_eq!(e.get(&database), Some(&None));

    for server in [s1, s2, s3] {
        drop_server(&pool, server).await;
    }
}
