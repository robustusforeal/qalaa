#![allow(clippy::expect_used, clippy::unwrap_used)]
//! The demo sign-in against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-web -- --ignored`. The tests share one database, so they run one
//! at a time.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::{db, secret::Secret, store};
use qalaa_web::web::{AppState, Config, app};
use tower::ServiceExt;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn state(demo: bool) -> AppState {
    let url =
        std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL must be set");
    let pool = db::connect(&Secret::new(url)).await.expect("connect");
    db::migrate(&pool).await.expect("migrate");
    sqlx::query("TRUNCATE users, setup_state CASCADE")
        .execute(&pool)
        .await
        .expect("wipe");
    store::ensure_demo_user(&pool).await.expect("demo user");
    let cfg = Config {
        demo,
        ..Config::default()
    };
    AppState::new(
        pool,
        SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap())
            .expect("key"),
        cfg,
    )
}

async fn call(
    router: &axum::Router,
    method: Method,
    path: &str,
    cookie: &str,
    csrf: &str,
) -> (StatusCode, Vec<String>, String) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, format!("qalaa_lang=en; {cookie}"))
        .header("x-csrf-token", csrf)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let set: Vec<String> = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, set, String::from_utf8_lossy(&body).into_owned())
}

fn pair(set: &[String], name: &str) -> String {
    set.iter()
        .find_map(|c| c.strip_prefix(&format!("{name}=")))
        .map(|v| v.split(';').next().unwrap().to_owned())
        .unwrap_or_default()
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_demo_button_signs_in_a_viewer_who_cannot_write() {
    let _g = LOCK.lock().await;
    let router = app(state(true).await);

    let (st, set, body) = call(&router, Method::GET, "/login", "", "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        body.contains("action=\"/demo/enter\""),
        "the button is on the login page"
    );
    assert!(
        body.contains("You&#39;re looking at a demo") || body.contains("You're looking at a demo")
    );
    let csrf = pair(&set, "__Host-qalaa_csrf");
    assert!(!csrf.is_empty());

    let (st, set, _) = call(
        &router,
        Method::POST,
        "/demo/enter",
        &format!("__Host-qalaa_csrf={csrf}"),
        &csrf,
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let session = pair(&set, "__Host-qalaa_session");
    assert!(!session.is_empty());

    let jar = format!("__Host-qalaa_session={session}");
    let (st, _, body) = call(&router, Method::GET, "/home", &jar, "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Install Qalaa on your own server"));

    // The session's own CSRF token is not needed: the gate answers first.
    let (st, _, body) = call(&router, Method::POST, "/apps/new", &jar, "x").await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert!(body.contains("Disabled in the demo"));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn the_demo_user_has_no_password_that_works() {
    let _g = LOCK.lock().await;
    let st = state(true).await;
    let u = store::find_user_by_name(&st.pool, store::DEMO_USERNAME)
        .await
        .unwrap()
        .expect("exists");
    assert_eq!(u.role, qalaa_core::role::Role::Viewer);
    // The stored value is not a password hash at all, so nothing can match it.
    assert!(!u.password_hash.starts_with("$argon2"));
    for _ in 0..2 {
        let guess = qalaa_core::auth::token::new_token().unwrap();
        assert!(!qalaa_core::auth::password::verify(
            &guess,
            &u.password_hash
        ));
    }
    // Idempotent.
    assert_eq!(store::ensure_demo_user(&st.pool).await.unwrap(), u.id);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn outside_demo_mode_the_entry_does_not_exist() {
    let _g = LOCK.lock().await;
    let router = app(state(false).await);
    let (_, set, body) = call(&router, Method::GET, "/login", "", "").await;
    assert!(!body.contains("/demo/enter") && !body.contains("looking at a demo"));
    let csrf = pair(&set, "__Host-qalaa_csrf");
    let (st, _, _) = call(
        &router,
        Method::POST,
        "/demo/enter",
        &format!("__Host-qalaa_csrf={csrf}"),
        &csrf,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}
