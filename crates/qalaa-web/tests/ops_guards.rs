#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Role guards of the scheduled jobs, the Docker cleanup and the security checks. They need
//! no database: the pool is lazy and points nowhere, so a request that passes a gate fails
//! later with 500 and one that is refused answers 403 before any query.

use std::time::Duration;

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::store::{SessionInfo, Stage};
use qalaa_web::web::{AppState, Authed, Config, Ctx, routes};
use tower::ServiceExt;
use uuid::Uuid;

fn state() -> AppState {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy("postgres://nobody:none@127.0.0.1:1/none")
        .expect("lazy pool");
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    AppState::new(
        pool,
        SecretBox::from_key_bytes(&key).unwrap(),
        Config::default(),
    )
}

fn as_role(role: Role) -> axum::Router {
    let cx = Ctx {
        locale: Locale::En,
        csrf: "t".into(),
        ip: "203.0.113.9".into(),
        side: Default::default(),
        session: Some(Authed {
            id_hash: [0; 32],
            info: SessionInfo {
                user_id: Uuid::new_v4(),
                username: "someone".into(),
                role,
                stage: Stage::Full,
                csrf_token: "t".into(),
                totp_enrolled: true,
                scope: Default::default(),
            },
        }),
    };
    routes().layer(Extension(cx)).with_state(state())
}

fn post(path: &str, body: &str) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

async fn status(role: Role, req: Request<Body>) -> StatusCode {
    as_role(role).oneshot(req).await.unwrap().status()
}

/// Every route that changes something, with a plausible body.
fn writes(app: Uuid, job: Uuid, server: Uuid) -> Vec<(String, &'static str)> {
    vec![
        (
            format!("/apps/{app}/jobs"),
            "name=nightly&cron=0+3+*+*+*&timezone=UTC&command=ls",
        ),
        (format!("/apps/{app}/jobs/{job}/run"), ""),
        (format!("/apps/{app}/jobs/{job}/toggle"), "on=0"),
        (format!("/apps/{app}/jobs/{job}/delete"), ""),
        (format!("/servers/{server}/cleanup/run"), ""),
        (
            format!("/servers/{server}/cleanup/schedule"),
            "schedule=daily&hour=3",
        ),
        (format!("/servers/{server}/security/run"), ""),
        (
            format!("/apps/{app}/auto-rollback"),
            "enabled=on&watch=300&percent=50",
        ),
        (
            format!("/apps/{app}/domains/{job}/limits"),
            "rate_rps=5&rate_burst=10&ip_block=203.0.113.0%2F24",
        ),
        (format!("/apps/{app}/approvals/{job}/approve"), ""),
        (format!("/apps/{app}/approvals/{job}/refuse"), ""),
    ]
}

#[tokio::test]
async fn a_viewer_cannot_change_jobs_cleanup_or_run_checks() {
    let (app, job, server) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    for (path, body) in writes(app, job, server) {
        assert_eq!(
            status(Role::Viewer, post(&path, body)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

#[tokio::test]
async fn owner_and_admin_pass_the_gate_and_then_meet_the_missing_database() {
    let (app, job, server) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    for role in [Role::Owner, Role::Admin] {
        for (path, body) in writes(app, job, server) {
            let s = status(role, post(&path, body)).await;
            assert_ne!(s, StatusCode::FORBIDDEN, "{role:?} {path}");
        }
    }
}

#[tokio::test]
async fn bad_job_input_is_refused_before_the_database() {
    let app = Uuid::new_v4();
    let path = format!("/apps/{app}/jobs");
    for body in [
        "name=&cron=0+3+*+*+*&timezone=UTC&command=ls",
        "name=x&cron=61+*+*+*+*&timezone=UTC&command=ls",
        "name=x&cron=0+0+31+2+*&timezone=UTC&command=ls",
        "name=x&cron=0+3+*+*+*&timezone=Mars&command=ls",
        "name=x&cron=0+3+*+*+*&timezone=UTC&command=",
    ] {
        assert_eq!(
            status(Role::Admin, post(&path, body)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}"
        );
    }
}

#[tokio::test]
async fn bad_rate_limits_and_block_lists_are_refused_before_the_database() {
    let path = format!("/apps/{}/domains/{}/limits", Uuid::new_v4(), Uuid::new_v4());
    for body in [
        "rate_rps=0&rate_burst=&ip_block=",
        "rate_rps=5&rate_burst=0&ip_block=",
        "rate_rps=99999&rate_burst=&ip_block=",
        "rate_rps=5&rate_burst=5&ip_block=10.0.0.0%2F33",
    ] {
        assert_eq!(
            status(Role::Admin, post(&path, body)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}"
        );
    }
}

#[tokio::test]
async fn a_bad_cleanup_schedule_is_refused_before_the_database() {
    let path = format!("/servers/{}/cleanup/schedule", Uuid::new_v4());
    for body in [
        "schedule=hourly&hour=3",
        "schedule=daily&hour=24",
        "schedule=daily&hour=x",
    ] {
        assert_eq!(
            status(Role::Admin, post(&path, body)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}"
        );
    }
}

/// Recovering a server is the owner's alone: an administrator or a viewer is refused on
/// every one of its pages before any query.
#[tokio::test]
async fn only_the_owner_reaches_the_recovery_pages() {
    let server = Uuid::new_v4();
    let get = |path: String| Request::get(path).body(Body::empty()).unwrap();
    for role in [Role::Admin, Role::Viewer] {
        for req in [
            get(format!("/servers/{server}/recover")),
            post(&format!("/servers/{server}/recover/plan"), "to=x&point="),
            post(&format!("/servers/{server}/recover"), "to=x&confirm=x"),
        ] {
            assert_eq!(status(role, req).await, StatusCode::FORBIDDEN, "{role:?}");
        }
    }
    // Past the role gate the owner meets the missing database, not a refusal.
    let s = status(Role::Owner, get(format!("/servers/{server}/recover"))).await;
    assert_ne!(s, StatusCode::FORBIDDEN);
}

/// The deploy rules and moving an app are the owner's alone: an administrator or a viewer is
/// refused before any query. Bad rules are refused before the database too.
#[tokio::test]
async fn only_the_owner_changes_deploy_rules_and_moves_apps() {
    let app = Uuid::new_v4();
    let rules = format!("/apps/{app}/deploy-policy");
    let moves = format!("/apps/{app}/move");
    let scan = format!("/apps/{app}/scan-policy");
    let get = |path: String| Request::get(path).body(Body::empty()).unwrap();
    for role in [Role::Admin, Role::Viewer] {
        for req in [
            post(&rules, "hours=24"),
            post(&moves, "to=x&confirm=x"),
            get(moves.clone()),
            post(&scan, "mode=warn&threshold=high"),
        ] {
            assert_eq!(status(role, req).await, StatusCode::FORBIDDEN, "{role:?}");
        }
    }
    for req in [
        post(&rules, "hours=24"),
        post(&moves, "to=x&confirm=x"),
        post(&scan, "mode=warn&threshold=high"),
    ] {
        assert_ne!(status(Role::Owner, req).await, StatusCode::FORBIDDEN);
    }
    for body in [
        "mode=on&threshold=high",
        "mode=block&threshold=unknown",
        "mode=warn",
    ] {
        assert_eq!(
            status(Role::Owner, post(&scan, body)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}"
        );
    }
    for body in ["hours=0", "hours=24&d4=on&start=18:00&end=17:00"] {
        assert_eq!(
            status(Role::Owner, post(&rules, body)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}"
        );
    }
    let bad = format!("/apps/{app}/auto-rollback");
    for body in [
        "enabled=on&watch=5&percent=50",
        "enabled=on&watch=300&percent=0",
    ] {
        assert_eq!(
            status(Role::Admin, post(&bad, body)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{body}"
        );
    }
}

/// Outgoing webhooks are the owner's alone, on every route that reads or changes them. An
/// administrator or a viewer is refused before any query.
#[tokio::test]
async fn only_the_owner_reaches_the_outgoing_webhooks() {
    let (hook, delivery) = (Uuid::new_v4(), Uuid::new_v4());
    let get = |path: &str| Request::get(path).body(Body::empty()).unwrap();
    let writes = || {
        vec![
            post(
                "/integrations/webhooks",
                "url=https%3A%2F%2Fhooks.example.com%2Fx&events=deploy.failed",
            ),
            post(&format!("/integrations/webhooks/{hook}/delete"), ""),
            post(
                &format!("/integrations/webhooks/{hook}/edit"),
                "events=deploy.failed",
            ),
            post(&format!("/integrations/webhooks/{hook}/test"), ""),
            post(
                &format!("/integrations/webhooks/deliveries/{delivery}/resend"),
                "",
            ),
        ]
    };
    for role in [Role::Admin, Role::Viewer] {
        assert_eq!(
            status(role, get("/integrations/webhooks")).await,
            StatusCode::FORBIDDEN,
            "{role:?} page"
        );
        for req in writes() {
            let uri = req.uri().to_string();
            assert_eq!(
                status(role, req).await,
                StatusCode::FORBIDDEN,
                "{role:?} {uri}"
            );
        }
    }
    for req in writes() {
        let uri = req.uri().to_string();
        assert_ne!(
            status(Role::Owner, req).await,
            StatusCode::FORBIDDEN,
            "{uri}"
        );
    }
}

/// Everyone signed in reads the resource use pages; an unknown range falls back to a day.
#[tokio::test]
async fn a_viewer_reads_resource_use() {
    let app = Uuid::new_v4();
    for path in [
        "/monitoring/usage".to_owned(),
        format!("/apps/{app}/usage"),
        format!("/apps/{app}/usage?range=year"),
    ] {
        let s = status(
            Role::Viewer,
            Request::get(&path).body(Body::empty()).unwrap(),
        )
        .await;
        assert_ne!(s, StatusCode::FORBIDDEN, "{path}");
        assert_ne!(s, StatusCode::NOT_FOUND, "{path} is a registered route");
    }
}

/// The pages build some keys at run time (`security.fix.<check>`, `jobs.code.<code>`), which
/// the key scanner cannot see. Each one must exist in both languages.
#[test]
fn every_key_built_at_run_time_is_translated() {
    use qalaa_core::i18n::{AR_JSON, EN_JSON, parse};
    let mut keys: Vec<String> = Vec::new();
    for id in qalaa_core::secchecks::IDS {
        for family in ["check", "fix", "unknown"] {
            keys.push(format!("security.{family}.{id}"));
        }
    }
    for s in ["pass", "warn", "unknown"] {
        keys.push(format!("security.status.{s}"));
    }
    for c in [
        "no_container",
        "no_server",
        "run_failed",
        "no_exit_status",
        "interrupted",
        "timed_out",
        "cancelled",
    ] {
        keys.push(format!("jobs.code.{c}"));
    }
    for s in ["due", "running", "succeeded", "failed"] {
        keys.push(format!("jobs.status.{s}"));
    }
    for s in ["schedule", "manual"] {
        keys.push(format!("jobs.trigger.{s}"));
    }
    for c in [
        "ssh_failed",
        "interrupted",
        "inventory_incomplete",
        "docker_failed",
        "db_failed",
    ] {
        keys.push(format!("cleanup.code.{c}"));
    }
    for s in ["off", "daily", "weekly"] {
        keys.push(format!("cleanup.schedule.{s}"));
    }
    for k in [
        "jobs.invalid.name",
        "jobs.invalid.cron",
        "jobs.invalid.timezone",
        "jobs.invalid.command",
    ] {
        keys.push(k.to_owned());
    }
    for k in qalaa_core::proxy::config::ERROR_KEYS {
        keys.push((*k).to_owned());
    }
    for e in qalaa_core::database::Engine::ALL {
        keys.push(format!("databases.engine.{}", e.as_str()));
        keys.push(format!("templates.db.{}", e.as_str()));
    }
    for w in qalaa_core::logsearch::Window::ALL {
        keys.push(format!("logsearch.range.{}", w.as_str()));
    }
    for c in qalaa_core::recovery::CODES {
        keys.push(format!("recover.code.{c}"));
    }
    for c in qalaa_core::backup::job::CODES {
        keys.push(format!("backups.code.{c}"));
    }
    for k in qalaa_core::recovery::StepKind::ALL {
        keys.push(format!("recover.step.{}", k.as_str()));
    }
    for s in ["pending", "running", "ok", "failed", "skipped"] {
        keys.push(format!("recover.step_status.{s}"));
    }
    for s in ["running", "finished"] {
        keys.push(format!("recover.state.{s}"));
    }
    keys.push("recover.invalid.same_server".to_owned());
    for m in qalaa_core::monitor::RULE_METRICS {
        keys.push(format!("metric.{m}"));
    }
    for e in qalaa_core::outgoing::EVENTS {
        keys.push(format!("hooks.event.{e}"));
    }
    for s in ["pending", "ok", "failed"] {
        keys.push(format!("hooks.status.{s}"));
    }
    for r in qalaa_core::monitor::usage::Range::ALL {
        keys.push(format!("usage.range.{}", r.as_str()));
    }
    let (ar, en) = (parse(AR_JSON).unwrap(), parse(EN_JSON).unwrap());
    for k in keys {
        assert!(ar.contains_key(&k), "missing in ar.json: {k}");
        assert!(en.contains_key(&k), "missing in en.json: {k}");
    }
}
