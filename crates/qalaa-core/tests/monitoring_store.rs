//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.
//! Tests use names of their own (random ids), so they can run side by side.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::auth::token::{hash_token, random_bytes};
use qalaa_core::monitor::rules::{Decision, NewRule, Op, Severity, State, step};
use qalaa_core::monitor::store as m;
use qalaa_core::monitor::{Entity, Sample, cutoffs, hour_start};
use qalaa_core::store::{self, Stage};
use qalaa_core::terminal::{self, NewSession, Progress, Recorder, Stream};
use sqlx::PgPool;
use uuid::Uuid;

/// Tests that close or list sessions across the whole table run one at a time.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn random_vault() -> SecretBox {
    SecretBox::from_key_bytes(&random_bytes::<32>().unwrap()).unwrap()
}

fn sample(entity: Entity, metric: &'static str, value: f64) -> Sample {
    Sample {
        entity,
        metric,
        value,
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn raw_row(pool: &PgPool, target: &str, metric: &str, at: i64, value: f64) {
    sqlx::query(
        "INSERT INTO metrics (target, metric, at, value) VALUES ($1, $2, to_timestamp($3::bigint::float8), $4)",
    )
    .bind(target)
    .bind(metric)
    .bind(at)
    .bind(value)
    .execute(pool)
    .await
    .unwrap();
}

async fn count(pool: &PgPool, table_sql: &'static str, target: &str) -> i64 {
    sqlx::query_scalar(table_sql)
        .bind(target)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn samples_are_stored_and_read_back() {
    let pool = pool().await;
    let server = Uuid::new_v4();
    let disk = Entity::Disk("/data".into());
    let samples = [
        sample(Entity::Server, "cpu_pct", 42.5),
        sample(disk.clone(), "disk_pct", 88.0),
        sample(
            Entity::Container("db".into()),
            "container_restart_count",
            5.0,
        ),
        sample(
            Entity::Container("db".into()),
            "container_restart_count",
            3.0,
        ),
    ];
    m::insert_samples(&pool, server, &samples).await.unwrap();
    m::insert_samples(&pool, server, &[]).await.unwrap();

    let latest = m::latest(&pool).await.unwrap();
    let cpu = latest
        .iter()
        .find(|l| l.target == Entity::Server.target(server) && l.metric == "cpu_pct")
        .unwrap();
    assert!((cpu.value - 42.5).abs() < 1e-9 && cpu.age_secs < 60.0);
    assert!(
        latest
            .iter()
            .any(|l| l.target == disk.target(server) && l.metric == "disk_pct")
    );

    let prefix = format!("container:{server}/");
    let low = m::lowest_since(&pool, &prefix, "container_restart_count", 600)
        .await
        .unwrap();
    assert_eq!(low.len(), 1);
    assert!((low[&format!("{prefix}db")] - 3.0).abs() < 1e-9);

    let target = Entity::Server.target(server);
    let series = m::series(
        &pool,
        std::slice::from_ref(&target),
        &["cpu_pct", "mem_pct"],
        3600,
    )
    .await
    .unwrap();
    assert_eq!(series[&(target, "cpu_pct".to_owned())], vec![42.5]);
    assert_eq!(series.len(), 1);
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn old_samples_roll_up_into_hours_once_and_then_go() {
    let pool = pool().await;
    let target = format!("server:{}", Uuid::new_v4());
    let t = now();
    let h0 = hour_start(t - 5 * 86_400);
    for (off, v) in [(60, 10.0), (1800, 20.0), (3000, 60.0)] {
        raw_row(&pool, &target, "cpu_pct", h0 + off, v).await;
    }
    raw_row(&pool, &target, "cpu_pct", t - 3600, 99.0).await; // recent: stays raw
    let ancient = hour_start(t - 40 * 86_400);
    raw_row(&pool, &target, "cpu_pct", ancient + 5, 1.0).await; // past even the hourly keep

    let first = m::rollup_and_prune(&pool, cutoffs(t), t).await.unwrap();
    assert!(
        first.raw_deleted >= 4 && first.rolled_rows >= 2,
        "{first:?}"
    );

    let hourly = |hour: i64| {
        let pool = pool.clone();
        let target = target.clone();
        async move {
            sqlx::query_as::<_, (f64, f64, i32)>(
                "SELECT avg_value, max_value, samples FROM metrics_hourly
                 WHERE target = $1 AND metric = 'cpu_pct' AND hour = to_timestamp($2::bigint::float8)",
            )
            .bind(&target)
            .bind(hour)
            .fetch_optional(&pool)
            .await
            .unwrap()
        }
    };
    let (avg, max, n) = hourly(h0).await.expect("the hour was rolled up");
    assert!((avg - 30.0).abs() < 1e-9 && (max - 60.0).abs() < 1e-9 && n == 3);
    assert!(hourly(ancient).await.is_none(), "30 days is the limit");
    let raw_left = count(
        &pool,
        "SELECT count(*) FROM metrics WHERE target = $1",
        &target,
    )
    .await;
    assert_eq!(raw_left, 1, "only the recent row is still raw");

    // A second run changes nothing: no double counting.
    m::rollup_and_prune(&pool, cutoffs(t), t).await.unwrap();
    assert_eq!(hourly(h0).await.unwrap().2, 3);
}

fn new_rule(metric: &str, server: Option<Uuid>, app: Option<Uuid>) -> NewRule {
    NewRule {
        metric: metric.into(),
        op: Op::Gt,
        threshold: 80.0,
        for_secs: 120,
        severity: Severity::Critical,
        cooldown_secs: 600,
        server_id: server,
        app_id: app,
    }
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn the_default_rules_are_seeded() {
    let pool = pool().await;
    let rules = m::list_rules(&pool).await.unwrap();
    let find = |metric: &str| {
        rules
            .iter()
            .find(|r| r.metric == metric && r.server_id.is_none() && r.app_id.is_none())
    };
    let disk = find("disk_pct").expect("disk rule");
    assert_eq!(
        (disk.op, disk.threshold as i64, disk.for_secs),
        (Op::Gt, 85, 0)
    );
    let mem = find("mem_pct").expect("memory rule");
    assert_eq!((mem.threshold as i64, mem.for_secs), (90, 300));
    let cpu = find("cpu_pct").expect("cpu rule");
    assert_eq!((cpu.threshold as i64, cpu.for_secs), (90, 600));
    let restarts = find("container_restarts_10m").expect("restart rule");
    assert_eq!(
        (restarts.threshold as i64, restarts.severity),
        (3, Severity::Critical)
    );
    let stopped = find("container_running").expect("stopped container rule");
    assert_eq!((stopped.op, stopped.for_secs), (Op::Lt, 120));
    let oom = find("container_oom").expect("out-of-memory rule");
    assert_eq!((oom.op, oom.severity), (Op::Gt, Severity::Critical));
    let health = find("app_health_ok").expect("health rule");
    assert_eq!((health.op, health.for_secs), (Op::Lt, 120));
    let up = find("server_up").expect("reachability rule");
    assert_eq!((up.op, up.for_secs), (Op::Lt, 180));
    let tls = find("tls_days_left").expect("certificate rule");
    assert_eq!((tls.op, tls.threshold as i64), (Op::Lt, 14));
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn rules_can_be_added_scoped_switched_and_removed() {
    let pool = pool().await;
    let (app, server) = new_app(&pool, &[]).await;
    let id = m::add_rule(&pool, &new_rule("mem_pct", Some(server), None))
        .await
        .unwrap()
        .unwrap();
    let id2 = m::add_rule(&pool, &new_rule("app_health_ok", None, Some(app)))
        .await
        .unwrap()
        .unwrap();
    let rules = m::list_rules(&pool).await.unwrap();
    let r = rules.iter().find(|r| r.id == id).unwrap();
    assert_eq!(
        (r.server_id, r.app_id, r.for_secs, r.cooldown_secs),
        (Some(server), None, 120, 600)
    );
    assert!(m::set_rule_enabled(&pool, id, false).await.unwrap());
    assert!(
        !m::list_rules(&pool)
            .await
            .unwrap()
            .iter()
            .find(|r| r.id == id)
            .unwrap()
            .enabled
    );
    assert!(
        !m::set_rule_enabled(&pool, Uuid::new_v4(), true)
            .await
            .unwrap()
    );
    // A scope that names nothing is refused, not stored.
    assert!(
        m::add_rule(&pool, &new_rule("mem_pct", Some(Uuid::new_v4()), None))
            .await
            .unwrap()
            .is_none()
    );
    assert!(m::delete_rule(&pool, id).await.unwrap());
    assert!(!m::delete_rule(&pool, id).await.unwrap());
    // Deleting the app deletes the rule that watched it.
    sqlx::query("DELETE FROM apps WHERE id = $1")
        .bind(app)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        !m::list_rules(&pool)
            .await
            .unwrap()
            .iter()
            .any(|r| r.id == id2)
    );
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn alert_state_survives_and_the_machine_continues_from_it() {
    let pool = pool().await;
    let id = m::add_rule(
        &pool,
        &NewRule {
            for_secs: 600,
            cooldown_secs: 0,
            ..new_rule("cpu_pct", None, None)
        },
    )
    .await
    .unwrap()
    .unwrap();
    let rule = m::list_rules(&pool)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap();
    let target = format!("server:{}", Uuid::new_v4());

    let (s1, d1) = step(&rule, State::default(), Some(95.0), 1000);
    assert_eq!(d1, Decision::Nothing);
    m::save_state(&pool, id, &target, &s1).await.unwrap();

    // "After a restart": read the state back and carry on.
    let loaded = m::load_states(&pool).await.unwrap();
    let back = loaded[&(id, target.clone())];
    assert_eq!(back, s1);
    let (s2, d2) = step(&rule, back, Some(95.0), 1600);
    assert_eq!(d2, Decision::Fire, "600 seconds after the first breach");
    m::save_state(&pool, id, &target, &s2).await.unwrap();
    assert!(m::firing_targets(&pool).await.unwrap().contains(&target));

    let (s3, d3) = step(
        &rule,
        m::load_states(&pool).await.unwrap()[&(id, target.clone())],
        Some(1.0),
        1660,
    );
    assert_eq!(d3, Decision::Resolve);
    m::save_state(&pool, id, &target, &s3).await.unwrap();
    assert!(!m::firing_targets(&pool).await.unwrap().contains(&target));

    // An empty state is not kept.
    m::save_state(&pool, id, &target, &State::default())
        .await
        .unwrap();
    assert!(
        !m::load_states(&pool)
            .await
            .unwrap()
            .contains_key(&(id, target))
    );
    m::delete_rule(&pool, id).await.unwrap();
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn history_records_events_and_what_was_delivered() {
    let pool = pool().await;
    let label = format!("srv-{}", Uuid::new_v4());
    let id = m::add_history(
        &pool,
        &m::NewHistory {
            event: "firing",
            rule_id: None,
            metric: "disk_pct",
            severity: "warning",
            target: "server:x/disk:/",
            label: &label,
            value: Some(91.0),
            threshold: 85.0,
        },
    )
    .await
    .unwrap();
    m::set_delivery(&pool, id, "email:ok webhook:failed")
        .await
        .unwrap();
    let rows = m::list_history(&pool, 500).await.unwrap();
    let row = rows.iter().find(|r| r.id == id).unwrap();
    assert_eq!(
        (
            row.event.as_str(),
            row.label.as_str(),
            row.delivery.as_str()
        ),
        ("firing", label.as_str(), "email:ok webhook:failed")
    );
    assert!((row.at - now()).abs() < 120);
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn the_webhook_secret_is_sealed_and_kept_when_only_the_address_changes() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let vault = random_vault();
    m::delete_webhook(&pool).await.unwrap();
    assert!(m::webhook_view(&pool).await.unwrap().is_none());
    // No secret yet and none given: nothing is saved.
    assert!(
        !m::put_webhook(&pool, &vault, "https://hooks.example.com/a", None, true)
            .await
            .unwrap()
    );

    let secret = random_bytes::<32>().unwrap();
    assert!(
        m::put_webhook(
            &pool,
            &vault,
            "https://hooks.example.com/a",
            Some(&secret),
            true
        )
        .await
        .unwrap()
    );
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT secret_enc FROM alert_webhook")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        !sealed.windows(secret.len()).any(|w| w == secret),
        "the secret is not stored in the clear"
    );

    assert!(
        m::put_webhook(&pool, &vault, "https://hooks.example.com/b", None, false)
            .await
            .unwrap()
    );
    let cfg = m::get_webhook(&pool, &vault).await.unwrap().unwrap();
    assert_eq!(
        (cfg.url.as_str(), cfg.enabled),
        ("https://hooks.example.com/b", false)
    );
    assert_eq!(cfg.secret, secret, "the old secret stayed");
    assert!(
        format!("{cfg:?}").contains("<redacted>"),
        "Debug never prints the secret"
    );
    assert!(
        m::get_webhook(&pool, &random_vault()).await.is_err(),
        "another key cannot open it"
    );
    let view = m::webhook_view(&pool).await.unwrap().unwrap();
    assert!(!view.enabled);

    // The address must be https, also in the database.
    let bad = m::put_webhook(
        &pool,
        &vault,
        "http://hooks.example.com/a",
        Some(&secret),
        true,
    )
    .await;
    assert!(bad.is_err());
    m::delete_webhook(&pool).await.unwrap();
}

async fn owner_free_user(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO users (username, password_hash, role) VALUES ($1, 'x', 'admin') RETURNING id",
    )
    .bind(format!("u{}", Uuid::new_v4().simple()))
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn a_session_remembers_when_it_last_proved_its_user() {
    let pool = pool().await;
    let user = owner_free_user(&pool).await;
    let token = Uuid::new_v4().to_string();
    let id_hash = hash_token(&token);
    store::create_session(&pool, &id_hash, user, Stage::Full, "csrf")
        .await
        .unwrap();
    assert_eq!(store::reauth_age_secs(&pool, &id_hash).await.unwrap(), None);
    assert!(store::mark_reauth(&pool, &id_hash).await.unwrap());
    let age = store::reauth_age_secs(&pool, &id_hash)
        .await
        .unwrap()
        .unwrap();
    assert!((0.0..30.0).contains(&age), "{age}");
    // A session id nobody holds has no age and cannot be marked.
    let other = hash_token("no such session");
    assert!(!store::mark_reauth(&pool, &other).await.unwrap());
    assert_eq!(store::reauth_age_secs(&pool, &other).await.unwrap(), None);
    // The guard on top of it.
    assert!(terminal::guard(qalaa_core::role::Role::Owner, Some(age)).is_ok());
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, read in order"
)]
async fn a_terminal_session_is_recorded_sealed_and_listed() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let vault = random_vault();
    let user = owner_free_user(&pool).await;
    let (_, server) = new_app(&pool, &[]).await;
    let id = Uuid::new_v4();
    let container = "web-1";
    terminal::begin(
        &pool,
        &NewSession {
            id,
            user_id: user,
            username: "alice",
            server_id: server,
            server_name: "srv",
            container,
            ip: "203.0.113.9",
        },
    )
    .await
    .unwrap();

    let mut rec = Recorder::new(100, 30, now(), "web-1@srv");
    rec.event(0.1, Stream::Out, b"$ ");
    rec.event(0.5, Stream::In, b"ls\r");
    let sealed = rec.seal(&vault, id).unwrap();
    terminal::checkpoint(
        &pool,
        id,
        &Progress {
            sealed: &sealed,
            bytes_in: 3,
            bytes_out: 2,
            truncated: false,
        },
    )
    .await
    .unwrap();
    let mid = terminal::get(&pool, id).await.unwrap().unwrap();
    assert!(mid.ended_at.is_none() && mid.has_recording);

    rec.event(0.9, Stream::Out, b"file\r\n");
    let sealed = rec.seal(&vault, id).unwrap();
    let secs = terminal::finish(
        &pool,
        id,
        "client_closed",
        Some(&Progress {
            sealed: &sealed,
            bytes_in: 3,
            bytes_out: 8,
            truncated: false,
        }),
    )
    .await
    .unwrap();
    assert!(secs.is_some_and(|s| (0..30).contains(&s)));
    // Closing twice changes nothing.
    assert_eq!(
        terminal::finish(&pool, id, "idle_timeout", None)
            .await
            .unwrap(),
        None
    );

    let row = terminal::get(&pool, id).await.unwrap().unwrap();
    assert_eq!(
        (
            row.username.as_str(),
            row.container.as_str(),
            row.end_reason.as_deref(),
            row.bytes_out
        ),
        ("alice", container, Some("client_closed"), 8)
    );
    let stored = terminal::sealed_recording(&pool, id)
        .await
        .unwrap()
        .unwrap();
    let cast = terminal::open_recording(&vault, id, &stored).unwrap();
    assert!(String::from_utf8(cast).unwrap().contains("file"));
    assert!(terminal::open_recording(&vault, Uuid::new_v4(), &stored).is_err());
    assert!(
        terminal::list(&pool, 1000, None)
            .await
            .unwrap()
            .iter()
            .any(|r| r.id == id)
    );

    // A container name outside the allow-list cannot be stored.
    let bad = terminal::begin(
        &pool,
        &NewSession {
            id: Uuid::new_v4(),
            user_id: user,
            username: "a",
            server_id: server,
            server_name: "s",
            container: "a; id",
            ip: "x",
        },
    )
    .await;
    assert!(bad.is_err());
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
}

/// An ended session with a stored recording, `ended_days_ago` days old.
async fn recorded_session(pool: &PgPool, vault: &SecretBox, ended_days_ago: i32) -> Uuid {
    let (_, server) = new_app(pool, &[]).await;
    let id = Uuid::new_v4();
    terminal::begin(
        pool,
        &NewSession {
            id,
            user_id: owner_free_user(pool).await,
            username: "carol",
            server_id: server,
            server_name: "s",
            container: "c1",
            ip: "x",
        },
    )
    .await
    .unwrap();
    let mut rec = Recorder::new(80, 24, now(), "t");
    rec.event(0.1, Stream::Out, b"$ ");
    let sealed = rec.seal(vault, id).unwrap();
    let last = Progress {
        sealed: &sealed,
        bytes_in: 0,
        bytes_out: 2,
        truncated: false,
    };
    terminal::finish(pool, id, "client_closed", Some(&last))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE terminal_sessions SET ended_at = now() - make_interval(days => $2) WHERE id = $1",
    )
    .bind(id)
    .bind(ended_days_ago)
    .execute(pool)
    .await
    .unwrap();
    id
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn a_deleted_recording_is_gone_and_the_session_row_stays() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let vault = random_vault();
    let id = recorded_session(&pool, &vault, 0).await;
    assert!(
        terminal::get(&pool, id)
            .await
            .unwrap()
            .unwrap()
            .has_recording
    );

    assert!(terminal::delete_recording(&pool, id).await.unwrap());
    let row = terminal::get(&pool, id).await.unwrap().unwrap();
    assert!(!row.has_recording && row.recording_deleted, "{row:?}");
    assert_eq!(row.username, "carol", "the session row stays");
    assert!(
        terminal::sealed_recording(&pool, id)
            .await
            .unwrap()
            .is_none()
    );
    // Deleting twice, or an unknown session, changes nothing.
    assert!(!terminal::delete_recording(&pool, id).await.unwrap());
    assert!(
        !terminal::delete_recording(&pool, Uuid::new_v4())
            .await
            .unwrap()
    );
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn a_live_session_keeps_its_recording_when_a_delete_is_asked_for() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let vault = random_vault();
    let id = recorded_session(&pool, &vault, 0).await;
    sqlx::query("UPDATE terminal_sessions SET ended_at = NULL WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(!terminal::delete_recording(&pool, id).await.unwrap());
    assert!(
        terminal::get(&pool, id)
            .await
            .unwrap()
            .unwrap()
            .has_recording
    );
    // Close it again so no open session is left behind.
    terminal::finish(&pool, id, "client_closed", None)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn an_expired_recording_is_gone_and_the_session_row_stays() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let vault = random_vault();
    let old = recorded_session(&pool, &vault, 40).await;
    let fresh = recorded_session(&pool, &vault, 2).await;

    let gone = terminal::expire_recordings(&pool, 30).await.unwrap();
    assert!(gone >= 1);
    let old_row = terminal::get(&pool, old).await.unwrap().unwrap();
    assert!(!old_row.has_recording && old_row.recording_deleted);
    assert_eq!(old_row.username, "carol", "the session row stays");
    let fresh_row = terminal::get(&pool, fresh).await.unwrap().unwrap();
    assert!(fresh_row.has_recording && !fresh_row.recording_deleted);
}

#[tokio::test]
#[ignore = "needs QALAA_TEST_DATABASE_URL"]
async fn sessions_left_open_by_a_stop_are_closed_as_interrupted() {
    let _one = ONE_AT_A_TIME.lock().await;
    let pool = pool().await;
    let (_, server) = new_app(&pool, &[]).await;
    let id = Uuid::new_v4();
    terminal::begin(
        &pool,
        &NewSession {
            id,
            user_id: owner_free_user(&pool).await,
            username: "bob",
            server_id: server,
            server_name: "s",
            container: "c1",
            ip: "x",
        },
    )
    .await
    .unwrap();
    assert!(terminal::fail_interrupted(&pool).await.unwrap() >= 1);
    let row = terminal::get(&pool, id).await.unwrap().unwrap();
    assert_eq!(row.end_reason.as_deref(), Some("interrupted"));
    assert!(row.ended_at.is_some());
}
