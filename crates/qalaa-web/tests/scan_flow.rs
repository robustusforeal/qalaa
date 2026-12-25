#![allow(clippy::expect_used, clippy::unwrap_used)]
//! The scan rule of an app through the real route against a real Postgres.
//! Set QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-web -- --ignored`. The test reads
//! back only its own rows: the database is shared with other tests.

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use qalaa_core::apps::{self, CreateOutcome, NewApp};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::scan::{Mode, Policy, Severity};
use qalaa_core::scan_store;
use qalaa_core::store::{self, ServerRecord, SessionInfo, Stage};
use qalaa_core::{db, secret::Secret};
use qalaa_web::web::{AppState, Authed, Config, Ctx, routes};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn ctx(role: Role) -> Ctx {
    Ctx {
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
    }
}

async fn setup() -> (AppState, PgPool, Uuid) {
    let url =
        std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL must be set");
    let pool = db::connect(&Secret::new(url)).await.expect("connect");
    db::migrate(&pool).await.expect("migrate");
    let key: Vec<u8> = [Uuid::new_v4(), Uuid::new_v4()]
        .iter()
        .flat_map(|u| u.as_bytes().to_vec())
        .collect();
    let st = AppState::new(
        pool.clone(),
        SecretBox::from_key_bytes(&key).unwrap(),
        Config::default(),
    );
    let tag = Uuid::new_v4().simple().to_string();
    let rec = ServerRecord {
        id: Uuid::nil(),
        name: format!("srv-{tag}"),
        host: "203.0.113.7".into(),
        port: 22,
        ssh_user: "deploy".into(),
        ssh_key_path: "/k".into(),
        host_key_fingerprint: "SHA256:test".into(),
    };
    assert!(store::add_server(&pool, &rec).await.unwrap());
    let server = store::list_server_records(&pool)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == rec.name)
        .unwrap()
        .id;
    let app = Uuid::new_v4();
    let sealed = apps::seal_env(&st.vault, app, &[]).unwrap();
    let out = apps::create_app(
        &pool,
        &NewApp {
            id: app,
            name: &format!("app-{}", &tag[..12]),
            server_id: server,
            image_repo: "registry.example/web",
            digest: DIGEST,
            port: 8080,
            health_path: "/",
            env_enc: &sealed,
        },
    )
    .await
    .unwrap();
    assert_eq!(out, CreateOutcome::Created);
    (st, pool, app)
}

async fn post(st: &AppState, role: Role, app: Uuid, body: &str) -> StatusCode {
    let req = Request::post(format!("/apps/{app}/scan-policy"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))
        .unwrap();
    routes()
        .layer(Extension(ctx(role)))
        .with_state(st.clone())
        .oneshot(req)
        .await
        .unwrap()
        .status()
}

async fn audit_rows(pool: &PgPool, app: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = $1 AND resource = $2")
        .bind("app.scan_policy_set")
        .bind(format!("app:{app}"))
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_owner_sets_the_rule_and_the_change_is_audited() {
    let (st, pool, app) = setup().await;
    assert_eq!(
        scan_store::get_policy(&pool, app).await.unwrap().mode,
        Mode::Off
    );

    let s = post(&st, Role::Owner, app, "mode=block&threshold=high").await;
    assert!(s.is_redirection(), "{s}");
    let p = scan_store::get_policy(&pool, app).await.unwrap();
    assert_eq!(
        p,
        Policy {
            mode: Mode::Block,
            threshold: Severity::High
        }
    );
    assert_eq!(audit_rows(&pool, app).await, 1);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn others_and_bad_input_change_nothing_and_leave_no_audit_row() {
    let (st, pool, app) = setup().await;
    for role in [Role::Admin, Role::Viewer] {
        let s = post(&st, role, app, "mode=block&threshold=high").await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{role:?}");
    }
    let s = post(&st, Role::Owner, app, "mode=maybe&threshold=high").await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        scan_store::get_policy(&pool, app).await.unwrap().mode,
        Mode::Off
    );
    assert_eq!(audit_rows(&pool, app).await, 0);
}
