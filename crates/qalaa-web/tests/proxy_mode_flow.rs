#![allow(clippy::expect_used, clippy::unwrap_used)]
//! A rule an external proxy cannot enforce is never stored, and a server holding one does
//! not move to such a proxy. Both refusals happen before any SSH connection.
//! Set QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-web -- --ignored`.

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use qalaa_core::apps::{self, CreateOutcome, NewApp};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::proxy_external::ReverseProxy;
use qalaa_core::role::Role;
use qalaa_core::store::{self, ServerRecord, SessionInfo, Stage};
use qalaa_core::{db, proxy_store, secret::Secret};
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

async fn post(st: &AppState, path: String, body: &str) -> (StatusCode, String) {
    let req = Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))
        .unwrap();
    send(st, Role::Admin, req).await
}

async fn domain(pool: &PgPool, app: Uuid) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let host = format!("h{}.example.com", &id.simple().to_string()[..12]);
    proxy_store::add_domain(pool, id, app, &host).await.unwrap();
    (id, host)
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_rule_the_external_proxy_cannot_enforce_is_refused_and_not_stored() {
    let (st, pool, app) = setup().await;
    let server = apps::get_app(&pool, app).await.unwrap().unwrap().server_id;
    let (did, _) = domain(&pool, app).await;
    proxy_store::set_server_proxy_mode(&pool, server, ReverseProxy::Caddy, "websecure")
        .await
        .unwrap();
    for (path, body) in [
        (format!("domains/{did}/access"), "ip_allow=10.0.0.0%2F8"),
        (format!("domains/{did}/limits"), "rate_rps=5&rate_burst=10"),
        (format!("domains/{did}/edge"), "hsts=31536000"),
        ("maintenance".to_owned(), "enabled=on"),
    ] {
        let (status, page) = post(&st, format!("/apps/{app}/{path}"), body).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{path}: {page}");
    }
    assert_eq!(
        proxy_store::first_ruled_host(&pool, server).await.unwrap(),
        None
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_server_with_a_rule_keeps_the_managed_proxy_and_names_the_host() {
    let (st, pool, app) = setup().await;
    let server = apps::get_app(&pool, app).await.unwrap().unwrap().server_id;
    let (did, host) = domain(&pool, app).await;
    proxy_store::set_limits(&pool, app, did, None, "10.0.0.0/8")
        .await
        .unwrap();

    let (status, page) = post(&st, format!("/apps/{app}/proxy/mode"), "mode=traefik").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(page.contains(&host), "{page}");
    let (mode, _) = proxy_store::server_proxy_mode(&pool, server).await.unwrap();
    assert_eq!(mode, ReverseProxy::Qalaa);
}
