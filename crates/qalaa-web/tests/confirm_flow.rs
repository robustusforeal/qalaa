#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Every one-click destructive route asks first: the post without `confirm=yes` names the object
//! and changes nothing, the post with it acts.

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::apps::{self, CreateOutcome, NewApp};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::store::{self, ServerRecord, SessionInfo, Stage};
use qalaa_core::{db, secret::Secret};
use qalaa_web::web::{AppState, Authed, Config, Ctx, Side, routes};
use tower::ServiceExt;
use uuid::Uuid;

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn random_key() -> Vec<u8> {
    [Uuid::new_v4(), Uuid::new_v4()]
        .iter()
        .flat_map(|u| u.as_bytes().to_vec())
        .collect()
}

fn ctx(confirmed: bool) -> Ctx {
    Ctx {
        locale: Locale::En,
        csrf: "t".into(),
        ip: "203.0.113.9".into(),
        side: Side {
            confirmed,
            ..Default::default()
        },
        session: Some(Authed {
            id_hash: [0; 32],
            info: SessionInfo {
                user_id: Uuid::new_v4(),
                username: "someone".into(),
                role: Role::Owner,
                stage: Stage::Full,
                csrf_token: "t".into(),
                totp_enrolled: true,
                scope: Default::default(),
            },
        }),
    }
}

async fn setup() -> (AppState, Uuid) {
    let url =
        std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL must be set");
    let pool = db::connect(&Secret::new(url)).await.expect("connect");
    db::migrate(&pool).await.expect("migrate");
    let st = AppState::new(
        pool.clone(),
        SecretBox::from_key_bytes(&random_key()).unwrap(),
        Config::default(),
    );
    let tag = Uuid::new_v4().simple().to_string();
    let server = ServerRecord {
        id: Uuid::nil(),
        name: format!("srv-{tag}"),
        host: "203.0.113.7".into(),
        port: 22,
        ssh_user: "deploy".into(),
        ssh_key_path: "/k".into(),
        host_key_fingerprint: "SHA256:test".into(),
    };
    assert!(store::add_server(&pool, &server).await.unwrap());
    let server_id = store::list_server_records(&pool)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == server.name)
        .unwrap()
        .id;
    let id = Uuid::new_v4();
    let sealed = apps::seal_env(&st.vault, id, &[]).unwrap();
    let out = apps::create_app(
        &pool,
        &NewApp {
            id,
            name: &format!("app-{}", &tag[..12]),
            server_id,
            image_repo: "ghcr.io/acme/web",
            digest: DIGEST,
            port: 8080,
            health_path: "/",
            env_enc: &sealed,
        },
    )
    .await
    .unwrap();
    assert_eq!(out, CreateOutcome::Created);
    (st, id)
}

async fn send(st: &AppState, confirmed: bool, req: Request<Body>) -> (StatusCode, String) {
    let router = routes()
        .layer(Extension(ctx(confirmed)))
        .with_state(st.clone());
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn post(path: &str, body: &str) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

/// Posts twice to `path`; `count` is a query for how many of the object are left.
async fn asks_then_acts(st: &AppState, path: &str, form: &str, name: &str, count: &str) {
    let left = || async {
        sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count.to_owned()))
            .fetch_one(&st.pool)
            .await
            .unwrap()
    };
    assert_eq!(left().await, 1, "{path}: the fixture");
    let (s, html) = send(st, false, post(path, form)).await;
    assert_eq!(s, StatusCode::OK, "{path}: {html}");
    assert!(html.contains("name=\"confirm\" value=\"yes\""), "{path}");
    assert!(html.contains(name), "{path} does not name {name}: {html}");
    assert_eq!(left().await, 1, "{path} acted without being confirmed");
    let (s, html) = send(st, true, post(path, &format!("{form}&confirm=yes"))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{path}: {html}");
    assert_eq!(left().await, 0, "{path}");
}

async fn exec(st: &AppState, sql: String) {
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(&st.pool)
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_destructive_post_changes_nothing_until_it_is_confirmed() {
    let (st, app) = setup().await;
    let tag = Uuid::new_v4().simple().to_string();
    let count = |table: &str, id: Uuid| format!("SELECT count(*) FROM {table} WHERE id = '{id}'");

    // Secret.
    let (s, _) = send(
        &st,
        false,
        post(
            &format!("/apps/{app}/secrets"),
            "name=DB_PASSWORD&value=x1234567",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let path = format!("/apps/{app}/secrets/delete");
    let (s, html) = send(&st, false, post(&path, "name=DB_PASSWORD")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("DB_PASSWORD") && html.contains("name=\"confirm\""));
    assert!(
        send(&st, false, get(&format!("/apps/{app}")))
            .await
            .1
            .contains("DB_PASSWORD")
    );
    let (s, _) = send(&st, true, post(&path, "name=DB_PASSWORD&confirm=yes")).await;
    assert_eq!(s, StatusCode::SEE_OTHER);

    // Job.
    let id = Uuid::new_v4();
    exec(&st, format!("INSERT INTO app_jobs (id, app_id, name, cron, command, next_run_at) VALUES ('{id}', '{app}', 'job-{tag}', '0 0 * * *', 'true', now() + interval '1 day')")).await;
    asks_then_acts(
        &st,
        &format!("/apps/{app}/jobs/{id}/delete"),
        "",
        &format!("job-{tag}"),
        &count("app_jobs", id),
    )
    .await;

    // Backup target.
    let id = Uuid::new_v4();
    exec(&st, format!("INSERT INTO backup_targets (id, app_id, server_id, name, kind, volume, frequency, retention, enabled, next_run_at, next_drill_at) SELECT '{id}', id, server_id, 'bk-{tag}', 'volume', 'data', 'daily', 7, false, now() + interval '1 day', now() + interval '1 day' FROM apps WHERE id = '{app}'")).await;
    asks_then_acts(
        &st,
        &format!("/backups/targets/{id}/remove"),
        "",
        &format!("bk-{tag}"),
        &count("backup_targets", id),
    )
    .await;

    // Alert rule.
    let id: Uuid = sqlx::query_scalar("INSERT INTO alert_rules (metric, op, threshold, for_secs, severity, cooldown_secs) VALUES ('cpu_pct', 'gt', 99.5, 60, 'warning', 60) RETURNING id")
        .fetch_one(&st.pool)
        .await
        .unwrap();
    asks_then_acts(
        &st,
        &format!("/monitoring/rules/{id}/delete"),
        "",
        "99.5",
        &count("alert_rules", id),
    )
    .await;

    // Registry.
    let id = Uuid::new_v4();
    exec(
        &st,
        format!("INSERT INTO registries (id, host) VALUES ('{id}', 'r-{tag}.example')"),
    )
    .await;
    asks_then_acts(
        &st,
        &format!("/registries/{id}/delete"),
        "",
        &format!("r-{tag}.example"),
        &count("registries", id),
    )
    .await;

    // API token. A revoked token stays in the table, marked.
    let user: Uuid = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO users (username, password_hash, role) VALUES ('u-{}', 'x', 'viewer') RETURNING id",
        &tag[..12]
    )))
    .fetch_one(&st.pool)
    .await
    .unwrap();
    let g = qalaa_core::api_token::generate().unwrap();
    let id =
        qalaa_core::api_token::create(&st.pool, user, &format!("tk-{tag}"), Role::Viewer, &g, None)
            .await
            .unwrap()
            .unwrap();
    asks_then_acts(
        &st,
        &format!("/settings/tokens/{id}/revoke"),
        "",
        &format!("tk-{tag}"),
        &format!("{} AND revoked_at IS NULL", count("api_tokens", id)),
    )
    .await;

    // Server with no app on it.
    let id: Uuid = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "INSERT INTO servers (name, host, ssh_user, host_key_fingerprint, ssh_key_path) VALUES ('gone-{tag}', '203.0.113.8', 'deploy', 'SHA256:x', '/k') RETURNING id"
    )))
    .fetch_one(&st.pool)
    .await
    .unwrap();
    asks_then_acts(
        &st,
        &format!("/servers/{id}/remove"),
        "",
        &format!("gone-{tag}"),
        &count("servers", id),
    )
    .await;

    // Domain and stack: acting reaches the server over SSH, so only the question is checked.
    let id = Uuid::new_v4();
    exec(&st, format!("INSERT INTO domains (id, app_id, hostname) VALUES ('{id}', '{app}', '{tag}.example.com')")).await;
    let (s, html) = send(
        &st,
        false,
        post(&format!("/apps/{app}/domains/{id}/remove"), ""),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(html.contains(&format!("{tag}.example.com")) && html.contains("name=\"confirm\""));
    assert!(
        send(&st, false, get(&format!("/apps/{app}")))
            .await
            .1
            .contains(&tag)
    );

    exec(&st, format!("INSERT INTO app_stacks (app_id, compose, status) VALUES ('{app}', 'services: {{}}', 'running')")).await;
    let (s, html) = send(&st, false, post(&format!("/stacks/{app}/stop"), "")).await;
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(html.contains("name=\"confirm\""));
    let status: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT status FROM app_stacks WHERE app_id = '{app}'"
    )))
    .fetch_one(&st.pool)
    .await
    .unwrap();
    assert_eq!(status, "running");

    // Alert webhook and channel: one of each for the whole panel.
    exec(&st, "INSERT INTO alert_webhook (url, secret_enc) VALUES ('https://hooks.example/x', '\\x00') ON CONFLICT DO NOTHING".into()).await;
    asks_then_acts(
        &st,
        "/alerts/webhook/delete",
        "",
        "https://",
        "SELECT count(*) FROM alert_webhook",
    )
    .await;
    exec(&st, "INSERT INTO alert_channels (kind, secret_enc) VALUES ('slack', '\\x00') ON CONFLICT DO NOTHING".into()).await;
    asks_then_acts(
        &st,
        "/alerts/channels/slack/delete",
        "",
        "Slack",
        "SELECT count(*) FROM alert_channels WHERE kind = 'slack'",
    )
    .await;
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}
