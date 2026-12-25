//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{pool, vault};
use qalaa_core::monitor::Entity;
use qalaa_core::monitor::store as m;
use qalaa_core::monitor::usage::{APP_CPU, Range, summarize};
use qalaa_core::outgoing as o;
use uuid::Uuid;

/// The webhook table is global (a count limit, rows sealed under a key each run makes up),
/// so the tests that use it run one at a time and start from an empty table.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn clean_table(pool: &sqlx::PgPool) {
    sqlx::query("DELETE FROM outgoing_webhooks")
        .execute(pool)
        .await
        .unwrap();
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn events(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn a_webhook_keeps_its_secret_sealed_and_is_found_by_event() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (pool, vault) = (pool().await, vault());
    clean_table(&pool).await;
    let id = Uuid::new_v4();
    let url = format!("https://hooks.example.com/{id}");
    assert!(
        o::add(
            &pool,
            &vault,
            id,
            &url,
            &events(&["deploy.failed"]),
            b"s3cret"
        )
        .await
        .unwrap()
    );

    let raw: Vec<u8> = sqlx::query_scalar("SELECT secret_enc FROM outgoing_webhooks WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        !raw.windows(6).any(|w| w == b"s3cret"),
        "the stored secret is sealed"
    );

    let hit = o::subscribers(&pool, &vault, "deploy.failed")
        .await
        .unwrap();
    let mine = hit.iter().find(|h| h.id == id).expect("subscribed");
    assert_eq!(
        (mine.url.as_str(), mine.secret.as_slice()),
        (url.as_str(), &b"s3cret"[..])
    );
    let other = o::subscribers(&pool, &vault, "backup.failed")
        .await
        .unwrap();
    assert!(
        other.iter().all(|h| h.id != id),
        "not subscribed to that event"
    );

    // The seal is bound to the row: A's sealed secret copied onto B does not open.
    let b = Uuid::new_v4();
    assert!(
        o::add(
            &pool,
            &vault,
            b,
            &url,
            &events(&["deploy.failed"]),
            b"other"
        )
        .await
        .unwrap()
    );
    sqlx::query("UPDATE outgoing_webhooks SET secret_enc = $1 WHERE id = $2")
        .bind(&raw)
        .bind(b)
        .execute(&pool)
        .await
        .unwrap();
    assert!(o::config(&pool, &vault, b).await.is_err());
    o::delete(&pool, b).await.unwrap();
    o::delete(&pool, id).await.unwrap();
    clean_table(&pool).await;
}
#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn a_failed_delivery_is_sent_again_once_and_a_done_one_never() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (pool, vault) = (pool().await, vault());
    clean_table(&pool).await;
    let hook = Uuid::new_v4();
    o::add(
        &pool,
        &vault,
        hook,
        "https://hooks.example.com/x",
        &events(&["deploy.failed"]),
        b"k",
    )
    .await
    .unwrap();
    let d = Uuid::new_v4();
    o::create_delivery(&pool, d, hook, "deploy.failed", "{}")
        .await
        .unwrap();

    // Still pending and fresh: not resendable.
    assert!(o::begin_resend(&pool, d).await.unwrap().is_none());
    o::record_attempt(
        &pool,
        d,
        3,
        "failed",
        Some(500),
        "the receiver answered 500",
    )
    .await
    .unwrap();
    let rows = o::list_deliveries(&pool, 100).await.unwrap();
    let row = rows.iter().find(|r| r.id == d).unwrap();
    assert_eq!(
        (row.status.as_str(), row.attempts, row.code),
        ("failed", 3, Some(500))
    );

    // Two clicks: the first takes the delivery, the second finds it already pending.
    let job = o::begin_resend(&pool, d)
        .await
        .unwrap()
        .expect("failed can be resent");
    assert_eq!(
        (job.id, job.webhook, job.body.as_str()),
        (d, hook, "{}"),
        "same id, same body"
    );
    assert!(o::begin_resend(&pool, d).await.unwrap().is_none());

    o::record_attempt(&pool, d, 1, "ok", Some(200), "")
        .await
        .unwrap();
    assert!(
        o::begin_resend(&pool, d).await.unwrap().is_none(),
        "delivered stays delivered"
    );
    clean_table(&pool).await;
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn a_pending_delivery_a_restart_cut_short_reads_as_failed_and_can_be_resent() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (pool, vault) = (pool().await, vault());
    clean_table(&pool).await;
    let hook = Uuid::new_v4();
    o::add(
        &pool,
        &vault,
        hook,
        "https://hooks.example.com/x",
        &events(&["monitor.down"]),
        b"k",
    )
    .await
    .unwrap();
    let d = Uuid::new_v4();
    o::create_delivery(&pool, d, hook, "monitor.down", "{}")
        .await
        .unwrap();
    sqlx::query(
        "UPDATE webhook_deliveries SET updated_at = now() - interval '1 hour' WHERE id = $1",
    )
    .bind(d)
    .execute(&pool)
    .await
    .unwrap();
    let rows = o::list_deliveries(&pool, 100).await.unwrap();
    assert_eq!(rows.iter().find(|r| r.id == d).unwrap().status, "failed");
    assert!(o::begin_resend(&pool, d).await.unwrap().is_some());
    clean_table(&pool).await;
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn deleting_a_webhook_removes_its_history_and_the_count_is_capped() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (pool, vault) = (pool().await, vault());
    clean_table(&pool).await;
    let hook = Uuid::new_v4();
    o::add(
        &pool,
        &vault,
        hook,
        "https://hooks.example.com/x",
        &events(&["monitor.up"]),
        b"k",
    )
    .await
    .unwrap();
    let d = Uuid::new_v4();
    o::create_delivery(&pool, d, hook, "monitor.up", "{}")
        .await
        .unwrap();
    // An edit without an address keeps it, and the secret and history stay.
    let down = events(&["monitor.down"]);
    assert!(o::update(&pool, hook, None, &down).await.unwrap());
    let kept = o::config(&pool, &vault, hook).await.unwrap().unwrap();
    assert_eq!(
        (kept.url.as_str(), kept.secret.as_slice()),
        ("https://hooks.example.com/x", &b"k"[..])
    );
    sqlx::query("UPDATE webhook_deliveries SET status = 'ok' WHERE id = $1")
        .bind(d)
        .execute(&pool)
        .await
        .unwrap();
    let new = "https://hooks.example.com/new";
    assert!(o::update(&pool, hook, Some(new), &down).await.unwrap());
    assert_eq!(
        o::config(&pool, &vault, hook).await.unwrap().unwrap().url,
        new
    );
    assert!(!o::update(&pool, Uuid::new_v4(), None, &down).await.unwrap());
    let rows = o::list_deliveries(&pool, 1000).await.unwrap();
    let sent = rows.iter().find(|r| r.id == d).unwrap();
    assert_eq!(
        sent.url, "https://hooks.example.com/x",
        "where it really went"
    );
    assert!(o::delete(&pool, hook).await.unwrap());
    assert!(!o::delete(&pool, hook).await.unwrap(), "already gone");
    let rows = o::list_deliveries(&pool, 1000).await.unwrap();
    assert!(rows.iter().all(|r| r.id != d));

    // Fill up to the cap on a clean slate of our own: count what is there first.
    let have = o::list(&pool).await.unwrap().len() as i64;
    let mut added = Vec::new();
    for _ in have..o::MAX_HOOKS {
        let id = Uuid::new_v4();
        assert!(
            o::add(
                &pool,
                &vault,
                id,
                "https://hooks.example.com/y",
                &events(&["monitor.up"]),
                b"k"
            )
            .await
            .unwrap()
        );
        added.push(id);
    }
    let over = Uuid::new_v4();
    assert!(
        !o::add(
            &pool,
            &vault,
            over,
            "https://hooks.example.com/z",
            &events(&["monitor.up"]),
            b"k"
        )
        .await
        .unwrap()
    );
    for id in added {
        o::delete(&pool, id).await.unwrap();
    }
    clean_table(&pool).await;
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn app_use_comes_back_in_buckets_with_gaps_where_nothing_was_sampled() {
    let pool = pool().await;
    let app = Uuid::new_v4();
    let target = Entity::App(app).target(Uuid::nil());
    let now = now();
    let b = Range::Day.bucket_secs();
    // Two samples in one bucket (average 20), one two buckets later, nothing between.
    let base = (now / b) * b - 10 * b;
    for (at, v) in [
        (base + 5, 10.0),
        (base + 60, 30.0),
        (base + 2 * b + 5, 50.0),
    ] {
        sqlx::query("INSERT INTO metrics (target, metric, at, value) VALUES ($1, $2, to_timestamp($3::bigint::float8), $4)")
            .bind(&target)
            .bind(APP_CPU)
            .bind(at)
            .bind(v)
            .execute(&pool)
            .await
            .unwrap();
    }
    // An hourly row older than the raw window shows up in the month view.
    sqlx::query("INSERT INTO metrics_hourly (target, metric, hour, avg_value, max_value, samples) VALUES ($1, $2, to_timestamp($3::bigint::float8), 70, 80, 60)")
        .bind(&target)
        .bind(APP_CPU)
        .bind(((now - 10 * 86_400) / 3600) * 3600)
        .execute(&pool)
        .await
        .unwrap();

    let day = m::usage_series(&pool, &target, APP_CPU, Range::Day, now)
        .await
        .unwrap();
    let got: Vec<_> = day.iter().map(|p| (p.at, p.avg, p.max, p.n)).collect();
    assert_eq!(
        got,
        vec![(base, 20.0, 30.0, 2), (base + 2 * b, 50.0, 50.0, 1)],
        "no point for the empty bucket; the peak is the highest measurement, not the average"
    );
    let month = m::usage_series(&pool, &target, APP_CPU, Range::Month, now)
        .await
        .unwrap();
    assert!(
        month.len() >= 2,
        "the old hour and the recent raw rows: {month:?}"
    );
    assert!(
        (month[0].avg - 70.0).abs() < 1e-9,
        "the oldest point is the hourly row"
    );
    assert!((month[0].max - 80.0).abs() < 1e-9 && month[0].n == 60);
    // Rolling up must not change the value: 60 hourly measurements at 70 and 3 raw ones
    // (10, 30, 50) in one bucket weigh by their counts.
    let total: i64 = month.iter().map(|p| p.n).sum();
    assert_eq!(total, 63);
    let (avg, max) = summarize(&month).unwrap();
    assert!((avg - (70.0 * 60.0 + 90.0) / 63.0).abs() < 1e-9, "{avg}");
    assert!((max - 80.0).abs() < 1e-9);
    assert!(
        m::usage_series(&pool, "app:none", APP_CPU, Range::Week, now)
            .await
            .unwrap()
            .is_empty()
    );

    let avg = m::usage_average(&pool, std::slice::from_ref(&target), &[APP_CPU], 86_400)
        .await
        .unwrap();
    assert!((avg[&(target, APP_CPU.to_owned())] - 30.0).abs() < 1e-9);
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn a_restart_picks_up_pending_deliveries_with_their_tries_and_drops_old_ones() {
    let _one = ONE_AT_A_TIME.lock().await;
    let (pool, vault) = (pool().await, vault());
    clean_table(&pool).await;
    let hook = Uuid::new_v4();
    let url = format!("https://hooks.example.com/{hook}");
    assert!(
        o::add(&pool, &vault, hook, &url, &events(&["deploy.failed"]), b"s")
            .await
            .unwrap()
    );
    let [waiting, old, done] = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
    for id in [waiting, old, done] {
        o::create_delivery(&pool, id, hook, "deploy.failed", "{}")
            .await
            .unwrap();
    }
    o::record_attempt(&pool, waiting, 2, "pending", Some(503), "busy")
        .await
        .unwrap();
    o::record_attempt(&pool, done, 1, "ok", Some(200), "")
        .await
        .unwrap();
    sqlx::query(
        "UPDATE webhook_deliveries SET created_at = now() - interval '2 days' WHERE id = $1",
    )
    .bind(old)
    .execute(&pool)
    .await
    .unwrap();

    let claimed = o::claim_pending(&pool).await.unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!((claimed[0].0.id, claimed[0].1), (waiting, 2));
    let status: String = sqlx::query_scalar("SELECT status FROM webhook_deliveries WHERE id = $1")
        .bind(old)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "failed");
    // Just claimed, so the page cannot start a second run of it.
    assert!(o::begin_resend(&pool, waiting).await.unwrap().is_none());
    clean_table(&pool).await;
}
