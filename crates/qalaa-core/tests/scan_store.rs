#![allow(clippy::expect_used, clippy::unwrap_used)]
//! The scan rule and the recorded scans against a real Postgres (QALAA_TEST_DATABASE_URL).
//! Each test reads back only the rows of its own app.

mod common;

use qalaa_core::scan::store as scan_store;
use qalaa_core::scan::{self, Mode, Policy, Severity, Status};
use uuid::Uuid;

/// A deployment row for the app, the way the deploy path creates it.
async fn deployment(pool: &sqlx::PgPool, app: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO deployments (id, app_id, digest, status, idempotency_key)
         VALUES ($1, $2, $3, 'succeeded', $4)",
    )
    .bind(id)
    .bind(app)
    .bind(common::DIGEST_A)
    .bind(format!("key-{id}"))
    .execute(pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_app_without_a_row_is_not_scanned_and_a_rule_round_trips() {
    let pool = common::pool().await;
    let (app, server) = common::new_app(&pool, &[]).await;
    assert_eq!(
        scan_store::get_policy(&pool, app).await.unwrap(),
        Policy::default()
    );
    let rule = Policy {
        mode: Mode::Block,
        threshold: Severity::Medium,
    };
    assert!(scan_store::set_policy(&pool, app, &rule).await.unwrap());
    assert_eq!(scan_store::get_policy(&pool, app).await.unwrap(), rule);
    let warn = Policy {
        mode: Mode::Warn,
        threshold: Severity::Low,
    };
    assert!(scan_store::set_policy(&pool, app, &warn).await.unwrap());
    assert_eq!(scan_store::get_policy(&pool, app).await.unwrap(), warn);
    assert!(
        !scan_store::set_policy(&pool, Uuid::new_v4(), &rule)
            .await
            .unwrap()
    );
    common::drop_server(&pool, server).await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_scan_is_stored_with_its_counts_and_findings_and_read_back() {
    let pool = common::pool().await;
    let (app, server) = common::new_app(&pool, &[]).await;
    let dep = deployment(&pool, app).await;
    let report =
        scan::parse_report("CVE-1\tCRITICAL\topenssl\t3.0.1\t3.0.2\nCVE-2\tLOW\tzlib\t1.2\t\n");
    let policy = Policy {
        mode: Mode::Block,
        threshold: Severity::High,
    };
    let scanned = scan::judge(&policy, Ok(report), true);
    scan_store::save_result(&pool, dep, app, &scanned)
        .await
        .unwrap();
    // A second save for the same deployment keeps the first record.
    let other = scan::judge(&policy, Ok(scan::Report::default()), false);
    scan_store::save_result(&pool, dep, app, &other)
        .await
        .unwrap();

    let Some(got) = scan_store::get_result(&pool, dep).await.unwrap() else {
        panic!("the scan must be stored");
    };
    assert_eq!((got.status, got.overridden), (Status::Blocked, true));
    assert_eq!(got.report.count(Severity::Critical), 1);
    assert_eq!(got.report.count(Severity::Low), 1);
    assert_eq!(got.report.findings.len(), 2);
    assert_eq!(got.report.findings[0].id, "CVE-1");
    assert_eq!(got.report.findings[0].fixed, "3.0.2");
    let all = scan_store::list_for_app(&pool, app, 10).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].deployment, dep);
    common::drop_server(&pool, server).await;
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_unavailable_scan_keeps_its_note() {
    let pool = common::pool().await;
    let (app, server) = common::new_app(&pool, &[]).await;
    let dep = deployment(&pool, app).await;
    let policy = Policy {
        mode: Mode::Block,
        threshold: Severity::High,
    };
    let scanned = scan::judge(&policy, Err("scanner timed out".into()), false);
    scan_store::save_result(&pool, dep, app, &scanned)
        .await
        .unwrap();
    let Some(got) = scan_store::get_result(&pool, dep).await.unwrap() else {
        panic!("the scan must be stored");
    };
    assert_eq!(got.status, Status::Unavailable);
    assert_eq!(got.note, "scanner timed out");
    assert!(
        scan_store::get_result(&pool, Uuid::new_v4())
            .await
            .unwrap()
            .is_none()
    );
    common::drop_server(&pool, server).await;
}
