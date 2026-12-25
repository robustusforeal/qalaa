#![allow(clippy::expect_used, clippy::unwrap_used)]
//! The stack delete page offers to delete DNS records; earlier deployed files open in the editor.
//! Set QALAA_TEST_DATABASE_URL and run `cargo test -p qalaa-web -- --ignored`.

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode};
use qalaa_core::apps::{self, CreateOutcome};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::dns_store::{self, Created};
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::stack_store::{self, NewStack};
use qalaa_core::store::{self, ServerRecord, SessionInfo, Stage};
use qalaa_core::{db, proxy_store, secret::Secret};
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
    let stack = Uuid::new_v4();
    let sealed = apps::seal_env(&st.vault, stack, &[]).unwrap();
    let out = stack_store::create(
        &pool,
        &NewStack {
            id: stack,
            name: &format!("s-{}", &tag[..12]),
            server_id: server,
            env_enc: &sealed,
            compose: "services:\n  web:\n    image: nginx\n",
        },
    )
    .await
    .unwrap();
    assert_eq!(out, CreateOutcome::Created);
    (st, pool, stack)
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

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_delete_page_offers_the_records_the_panel_created() {
    let (st, pool, stack) = setup().await;
    let page = || Request::get(format!("/stacks/{stack}/delete")).body(Body::empty());
    let (status, body) = send(&st, Role::Admin, page().unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("remove_records"));

    let domain = Uuid::new_v4();
    let host = format!("h{}.example.com", &domain.simple().to_string()[..12]);
    proxy_store::add_domain(&pool, domain, stack, &host)
        .await
        .unwrap();
    let created = Created {
        zone_id: "z".into(),
        record_id: "r".into(),
        kind: "A".into(),
        content: "203.0.113.7".into(),
    };
    dns_store::remember(&pool, domain, &created).await.unwrap();

    let (_, body) = send(&st, Role::Admin, page().unwrap()).await;
    assert!(body.contains(&host) && body.contains("name=\"remove_records\""));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_last_deployed_files_are_kept_and_open_in_the_editor() {
    let (st, pool, stack) = setup().await;
    for n in 0..=stack_store::KEPT_VERSIONS {
        stack_store::keep_version(&pool, stack, &format!("# v{n}\n"))
            .await
            .unwrap();
    }
    stack_store::keep_version(&pool, stack, "# v5\n")
        .await
        .unwrap();
    let kept = stack_store::versions(&pool, stack).await.unwrap();
    assert_eq!(kept.len() as i64, stack_store::KEPT_VERSIONS);
    let newest = stack_store::version(&pool, stack, kept[0].0).await.unwrap();
    assert_eq!(newest.as_deref(), Some("# v5\n"));

    let oldest = kept.last().unwrap().0;
    let get = Request::get(format!("/stacks/{stack}/edit?version={oldest}"))
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(&st, Role::Admin, get).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("# v1"));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn only_the_owner_forgets_a_server_and_only_by_its_name() {
    let (st, pool, stack) = setup().await;
    let (server, name): (Uuid, String) = sqlx::query_as(
        "SELECT s.id, s.name FROM servers s JOIN apps a ON a.server_id = s.id WHERE a.id = $1",
    )
    .bind(stack)
    .fetch_one(&pool)
    .await
    .unwrap();
    let url = format!("/servers/{server}/forget");
    let post = |typed: &str| {
        Request::post(url.as_str())
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("name={typed}")))
            .unwrap()
    };
    let (status, _) = send(&st, Role::Admin, post(&name)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = send(&st, Role::Owner, post("other")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // the page lists what is on the server
    assert!(body.contains(&format!("s-{}", &name[4..16])));

    let (status, _) = send(&st, Role::Owner, post(&name)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM apps WHERE id = $1)
              + (SELECT count(*) FROM servers WHERE id = $2)",
    )
    .bind(stack)
    .bind(server)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
}
