//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.
//! One test only: the status page is a singleton row.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool};
use qalaa_core::apps;
use qalaa_core::status::State;
use qalaa_core::status::store::{self as status_store, Config};

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_public_page_shows_only_chosen_apps_and_none_of_their_internals() {
    let pool = pool().await;
    let (shown, _) = new_app(&pool, &[]).await;
    let (hidden, _) = new_app(&pool, &[]).await;
    let shown_rec = apps::get_app(&pool, shown).await.unwrap().unwrap();
    let hidden_rec = apps::get_app(&pool, hidden).await.unwrap().unwrap();

    let cfg = Config {
        enabled: true,
        slug: "test-status".into(),
        title: "Acme status".into(),
    };
    status_store::save(&pool, &cfg, &[(shown, "Website".into())])
        .await
        .unwrap();

    // Probes of both apps are recorded; only the chosen one is counted.
    for healthy in [true, true, true, false] {
        status_store::record(&pool, shown, healthy).await.unwrap();
        status_store::record(&pool, hidden, healthy).await.unwrap();
    }
    sqlx::query("INSERT INTO metrics (target, metric, value) VALUES ($1, 'app_health_ok', 1)")
        .bind(format!("app:{shown}"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO alert_history (event, metric, severity, target, label, value, threshold)
         VALUES ('firing', 'app_health_ok', 'critical', $1, $2, 0, 1),
                ('resolved', 'app_health_ok', 'critical', $1, $2, 1, 1)",
    )
    .bind(format!("app:{shown}"))
    .bind(&shown_rec.name)
    .execute(&pool)
    .await
    .unwrap();

    let page = status_store::public_page(&pool, "test-status")
        .await
        .unwrap()
        .expect("page is on");
    assert_eq!(page.title, "Acme status");
    assert_eq!(page.monitors.len(), 1);
    let m = &page.monitors[0];
    assert_eq!(m.name, "Website");
    assert_eq!(m.state, State::Up);
    assert_eq!(m.uptime_pct, Some(75.0));
    assert_eq!(m.incidents.len(), 1);
    assert!(m.incidents[0].end.is_some());

    // A server that cannot be read shows its app as down.
    sqlx::query("INSERT INTO metrics (target, metric, value) VALUES ($1, 'app_unreachable', 1)")
        .bind(format!("app:{shown}"))
        .execute(&pool)
        .await
        .unwrap();
    let page = status_store::public_page(&pool, "test-status")
        .await
        .unwrap()
        .expect("page is on");
    assert_eq!(page.monitors[0].state, State::Down);

    // Nothing about either app, its server or its image can be in what a visitor gets.
    let dump = format!("{page:?}");
    for needle in [
        shown_rec.name.as_str(),
        hidden_rec.name.as_str(),
        shown_rec.server_name.as_str(),
        shown_rec.image_repo.as_str(),
        "203.0.113.7",
        &shown.to_string(),
        &hidden.to_string(),
    ] {
        assert!(!dump.contains(needle), "leaked an internal value");
    }

    assert!(
        status_store::public_page(&pool, "other-slug")
            .await
            .unwrap()
            .is_none()
    );
    status_store::save(
        &pool,
        &Config {
            enabled: false,
            ..cfg
        },
        &[(shown, "Website".into())],
    )
    .await
    .unwrap();
    assert!(
        status_store::public_page(&pool, "test-status")
            .await
            .unwrap()
            .is_none(),
        "a page that is switched off answers like a missing one"
    );
}
