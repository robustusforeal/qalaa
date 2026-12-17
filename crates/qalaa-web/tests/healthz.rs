#![allow(clippy::expect_used, clippy::unwrap_used)]
//! `GET /healthz`: 503 with no database, 200 with one, never a cookie and never a detail.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_web::web::{AppState, Config, hook_routes};
use tower::ServiceExt;

fn state_with(pool: sqlx::PgPool) -> AppState {
    AppState::new(
        pool,
        SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap()).unwrap(),
        Config::default(),
    )
}

async fn ask(state: AppState) -> (StatusCode, bool, String) {
    let res = hook_routes()
        .with_state(state)
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let cookie = res.headers().contains_key(header::SET_COOKIE);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, cookie, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn answers_503_without_detail_when_the_database_is_down() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy("postgres://nobody:none@127.0.0.1:1/none")
        .expect("lazy pool");
    let (status, cookie, body) = ask(state_with(pool)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!cookie);
    assert_eq!(body, r#"{"status":"unavailable"}"#);
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn answers_200_when_the_database_works() {
    let url = std::env::var("QALAA_TEST_DATABASE_URL").expect("QALAA_TEST_DATABASE_URL");
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    let (status, cookie, body) = ask(state_with(pool)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!cookie);
    assert_eq!(body, r#"{"status":"ok"}"#);
}
