#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Installing from a template with the digest field empty, through the real route against a
//! real Postgres. No server answers here, so this covers what happens when the digest cannot
//! be read: the operator is told, and no app is left behind. Set QALAA_TEST_DATABASE_URL and
//! run `cargo test -p qalaa-web -- --ignored`.

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::apps::{self, CreateOutcome, NewApp};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::monitor::store::insert_samples;
use qalaa_core::monitor::{Entity, Sample};
use qalaa_core::role::Role;
use qalaa_core::store::{self, ServerRecord, SessionInfo, Stage};
use qalaa_core::{db, secret::Secret};
use qalaa_web::web::{AppState, Authed, Config, Ctx, routes};
use tower::ServiceExt;
use uuid::Uuid;

fn random_key() -> Vec<u8> {
    [Uuid::new_v4(), Uuid::new_v4()]
        .iter()
        .flat_map(|u| u.as_bytes().to_vec())
        .collect()
}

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

/// A server on a closed port with a key file that does not exist: connecting fails at once.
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
    let server = ServerRecord {
        id: Uuid::nil(),
        name: format!("srv-{}", Uuid::new_v4().simple()),
        host: "127.0.0.1".into(),
        port: 1,
        ssh_user: "deploy".into(),
        ssh_key_path: "/nonexistent/qalaa-test-key".into(),
        host_key_fingerprint: "SHA256:test".into(),
    };
    assert!(store::add_server(&pool, &server).await.unwrap());
    let id = store::list_server_records(&pool)
        .await
        .unwrap()
        .into_iter()
        .find(|s| s.name == server.name)
        .unwrap()
        .id;
    (st, id)
}

async fn send(st: &AppState, role: Role, req: Request<Body>) -> (StatusCode, String) {
    let router = routes().layer(Extension(ctx(role))).with_state(st.clone());
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn install(server: Uuid, name: &str) -> Request<Body> {
    Request::post("/apps/new")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "csrf=t&template=whoami&name={name}&server={server}&repo=traefik%2Fwhoami\
             &digest=&port=80&health=%2F&env="
        )))
        .unwrap()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn an_unresolved_digest_is_explained_and_creates_no_app() {
    let (st, server) = setup().await;
    let name = format!("w-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let (status, page) = send(&st, Role::Admin, install(server, &name)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{page}");
    assert!(page.contains("Could not get the digest"), "{page}");
    // The form comes back filled, so nothing has to be typed again.
    assert!(page.contains(&format!("value=\"{name}\"")), "{page}");
    let apps: i64 = sqlx::query_scalar("SELECT count(*) FROM apps WHERE name = $1")
        .bind(&name)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(apps, 0);
}

/// The server here never answers, so a duplicate name shows only if it is checked first.
#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_taken_name_is_refused_before_the_server_is_asked() {
    let (st, server) = setup().await;
    let name = format!("w-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let id = Uuid::new_v4();
    let sealed = apps::seal_env(&st.vault, id, &[]).unwrap();
    let digest = format!("sha256:{}", "a".repeat(64));
    let app = NewApp {
        id,
        name: &name,
        server_id: server,
        image_repo: "traefik/whoami",
        digest: &digest,
        port: 80,
        health_path: "/",
        env_enc: &sealed,
    };
    assert_eq!(
        apps::create_app(&st.pool, &app).await.unwrap(),
        CreateOutcome::Created
    );
    let (status, page) = send(&st, Role::Admin, install(server, &name)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{page}");
    assert!(page.contains("already exists"), "{page}");
}

/// The form shows what monitoring measured, and says so when the template needs more.
#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_server_short_of_room_is_marked_in_the_template_form() {
    let (st, server) = setup().await;
    let sample = |entity, metric, value| Sample {
        entity,
        metric,
        value,
    };
    let get = || {
        Request::get("/apps/new?template=whoami")
            .body(Body::empty())
            .unwrap()
    };
    let option = |page: &str| {
        let from = page.find(&format!("value=\"{server}\"")).expect("option");
        let len = page[from..].find("</option>").expect("closed option");
        page[from..from + len].to_owned()
    };
    let (_, page) = send(&st, Role::Admin, get()).await;
    assert!(!option(&page).contains("free:"), "{page}");

    let root = || Entity::Disk("/".into());
    let samples = [
        sample(Entity::Server, "mem_free_mb", 4096.0),
        sample(root(), "disk_free_mb", 20000.0),
    ];
    insert_samples(&st.pool, server, &samples).await.unwrap();
    let (status, page) = send(&st, Role::Admin, get()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(option(&page).contains("4096 MB"), "{page}");
    assert!(option(&page).contains("20000 MB"), "{page}");
    assert!(!option(&page).contains("may not fit"), "{page}");

    let samples = [sample(Entity::Server, "mem_free_mb", 1.0)];
    insert_samples(&st.pool, server, &samples).await.unwrap();
    let (_, page) = send(&st, Role::Admin, get()).await;
    assert!(option(&page).contains("may not fit"), "{page}");

    // Enough memory again, so only the disk can be what is short.
    let samples = [
        sample(Entity::Server, "mem_free_mb", 4096.0),
        sample(root(), "disk_free_mb", 1.0),
    ];
    insert_samples(&st.pool, server, &samples).await.unwrap();
    let (_, page) = send(&st, Role::Admin, get()).await;
    assert!(option(&page).contains("may not fit"), "{page}");
}
