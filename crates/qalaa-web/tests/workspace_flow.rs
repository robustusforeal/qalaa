#![allow(clippy::expect_used, clippy::unwrap_used)]
//! The workspace file through the real routes against a real Postgres.
//! Set QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-web -- --ignored`. The test reads
//! back only its own rows: the database is shared with other tests.

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use qalaa_core::apps;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::proxy_store;
use qalaa_core::role::Role;
use qalaa_core::store::{self, ServerRecord, SessionInfo, Stage};
use qalaa_core::workspace;
use qalaa_core::{db, secret::Secret};
use qalaa_web::web::{AppState, Authed, Config, Ctx, routes};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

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

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

struct Fixture {
    st: AppState,
    pool: PgPool,
    tag: String,
    file: String,
}

async fn setup() -> Fixture {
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
    let file = format!(
        r#"{{"version":1,"apps":[{{"name":"ws-{short}","server":"{server}","image":"registry.example/web",
        "port":8080,"health":{{"enabled":true,"path":"/up","expect":"2xx","timeout_secs":30}},
        "env":["DATABASE_URL"],"domains":["{tag}.example.com"]}}]}}"#,
        short = &tag[..12],
        server = rec.name,
    );
    Fixture {
        st,
        pool,
        tag,
        file,
    }
}

async fn post(f: &Fixture, role: Role, path: &str, body: String) -> StatusCode {
    let req = Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    routes()
        .layer(Extension(ctx(role)))
        .with_state(f.st.clone())
        .oneshot(req)
        .await
        .unwrap()
        .status()
}

async fn digest_of(f: &Fixture) -> String {
    let file = workspace::parse(&f.file).unwrap();
    let wanted: Vec<String> = file.apps.iter().map(|a| a.name.clone()).collect();
    let (panel, servers) = workspace::current(&f.pool, &f.st.vault, &wanted)
        .await
        .unwrap();
    workspace::plan(&file, &servers, &panel).digest()
}

async fn apply_rows(f: &Fixture) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'workspace.apply' AND detail::text LIKE $1",
    )
    .bind(format!("%ws-{}%", &f.tag[..12]))
    .fetch_one(&f.pool)
    .await
    .unwrap()
}

async fn my_app(f: &Fixture) -> Option<apps::AppRecord> {
    let name = format!("ws-{}", &f.tag[..12]);
    apps::list_apps(&f.pool)
        .await
        .unwrap()
        .into_iter()
        .find(|a| a.name == name)
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_plan_changes_nothing_and_the_apply_creates_the_app_and_is_audited() {
    let f = setup().await;
    let body = format!("file={}", encode(&f.file));
    assert_eq!(
        post(&f, Role::Admin, "/workspace/plan", body).await,
        StatusCode::OK
    );
    assert!(my_app(&f).await.is_none(), "a plan must not write");

    let digest = digest_of(&f).await;
    let body = format!("file={}&digest={digest}", encode(&f.file));
    assert_eq!(
        post(&f, Role::Admin, "/workspace/apply", body.clone()).await,
        StatusCode::OK
    );
    let Some(app) = my_app(&f).await else {
        panic!("the app must exist after the apply");
    };
    assert_eq!(
        (app.image_repo.as_str(), app.internal_port),
        ("registry.example/web", 8080)
    );
    let domains = proxy_store::list_domains(&f.pool, app.id).await.unwrap();
    assert_eq!(domains.len(), 1);
    assert_eq!(domains[0].hostname, format!("{}.example.com", f.tag));
    assert_eq!(apply_rows(&f).await, 1);

    // The same plan again is stale: the panel now matches the file.
    assert_eq!(
        post(&f, Role::Admin, "/workspace/apply", body).await,
        StatusCode::CONFLICT
    );
    assert_eq!(apply_rows(&f).await, 1);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_viewer_a_stale_digest_and_a_bad_file_change_nothing() {
    let f = setup().await;
    let digest = digest_of(&f).await;
    let good = format!("file={}&digest={digest}", encode(&f.file));
    assert_eq!(
        post(&f, Role::Viewer, "/workspace/apply", good).await,
        StatusCode::FORBIDDEN
    );
    let stale = format!("file={}&digest=0000", encode(&f.file));
    assert_eq!(
        post(&f, Role::Admin, "/workspace/apply", stale).await,
        StatusCode::CONFLICT
    );
    let bad = format!("file={}", encode("{\"version\":1,\"apps\":[],\"x\":1}"));
    assert_eq!(
        post(&f, Role::Admin, "/workspace/plan", bad).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert!(my_app(&f).await.is_none());
    assert_eq!(apply_rows(&f).await, 0);
}
