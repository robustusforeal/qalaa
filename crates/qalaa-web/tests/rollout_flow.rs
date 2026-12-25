#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Promote, abort and the app page of a gradual rollout through the real routes against a
//! real Postgres. The app has no domain, so ending a rollout needs no SSH connection.
//! Set QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-web -- --ignored`.

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use qalaa_core::apps::{self, Begin, CreateOutcome, DeployStatus, NewApp};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::rollout_store::{self, Rollout};
use qalaa_core::store::{self, ServerRecord, SessionInfo, Stage};
use qalaa_core::{db, proxy_store, secret::Secret};
use qalaa_web::web::{AppState, Authed, Config, Ctx, routes};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NEXT: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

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

async fn send(st: &AppState, role: Role, req: Request<Body>) -> (StatusCode, String) {
    let res = routes()
        .layer(Extension(ctx(role)))
        .with_state(st.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn post(st: &AppState, role: Role, app: Uuid, what: &str) -> StatusCode {
    let req = Request::post(format!("/apps/{app}/rollout/{what}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::empty())
        .unwrap();
    send(st, role, req).await.0
}

async fn open(pool: &PgPool, app: Uuid) {
    proxy_store::set_current_container(pool, app, "web-old")
        .await
        .unwrap();
    let key = Uuid::new_v4().simple().to_string();
    let Begin::Started(deployment) = apps::begin_deployment(pool, app, NEXT, &key, Uuid::new_v4())
        .await
        .unwrap()
    else {
        panic!("deploy starts");
    };
    apps::mark_running(pool, deployment).await.unwrap();
    let r = Rollout {
        app,
        deployment,
        container: "web-new".into(),
        digest: NEXT.into(),
        percent: 10,
        sticky: false,
    };
    rollout_store::insert(pool, &r).await.unwrap();
}

async fn state_of(pool: &PgPool, app: Uuid) -> (Option<String>, String, DeployStatus) {
    let a = apps::get_app(pool, app).await.unwrap().unwrap();
    let d = apps::list_deployments(pool, app, 1).await.unwrap();
    (a.current_container, a.pinned_digest, d[0].status)
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_viewer_sees_the_share_and_cannot_end_the_rollout() {
    let (st, pool, app) = setup().await;
    open(&pool, app).await;
    let page = Request::get(format!("/apps/{app}"))
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(&st, Role::Viewer, page).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<strong>10%</strong>"));
    assert!(!body.contains("/rollout/promote"));
    assert_eq!(
        post(&st, Role::Viewer, app, "promote").await,
        StatusCode::FORBIDDEN
    );
    assert!(rollout_store::get(&pool, app).await.unwrap().is_some());
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn promote_moves_the_app_to_the_new_version_and_abort_keeps_the_old_one() {
    let (st, pool, app) = setup().await;
    open(&pool, app).await;
    assert!(post(&st, Role::Admin, app, "abort").await.is_redirection());
    assert_eq!(
        state_of(&pool, app).await,
        (Some("web-old".into()), DIGEST.into(), DeployStatus::Failed)
    );
    // Nothing left to end.
    assert_eq!(
        post(&st, Role::Admin, app, "promote").await,
        StatusCode::CONFLICT
    );

    open(&pool, app).await;
    assert!(
        post(&st, Role::Admin, app, "promote")
            .await
            .is_redirection()
    );
    assert_eq!(
        state_of(&pool, app).await,
        (Some("web-new".into()), NEXT.into(), DeployStatus::Succeeded)
    );
    assert_eq!(rollout_store::get(&pool, app).await.unwrap(), None);
}
