#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Guards of `/api/v1` that need no database: the bearer-only rule, the error shape, that
//! the panel's CSRF layer does not apply, and the failed-attempt limit. The pool points
//! nowhere, so any lookup of a well-formed token would fail the test.

use std::time::Duration;

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::api_token;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::store::{SessionInfo, Stage};
use qalaa_web::web::{AppState, Authed, Config, Ctx, app, routes};
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

fn state() -> AppState {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy("postgres://nobody:none@127.0.0.1:1/none")
        .expect("lazy pool");
    AppState::new(
        pool,
        SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap()).unwrap(),
        Config::default(),
    )
}

async fn call(
    router: axum::Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let resp = router.oneshot(req).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, json)
}

fn assert_error(json: &Value, code: &str) {
    assert_eq!(json["error"]["code"], code, "{json}");
    assert!(
        json["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty())
    );
    assert_eq!(
        json.as_object().unwrap().len(),
        1,
        "only the error key: {json}"
    );
    assert_eq!(
        json["error"].as_object().unwrap().len(),
        2,
        "code and message only: {json}"
    );
}

#[tokio::test]
async fn no_credentials_is_a_json_401() {
    let (s, h, j) = call(
        app(state()),
        Request::get("/api/v1/apps").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(
        h[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    assert_error(&j, "unauthorized");
}

#[tokio::test]
async fn a_session_cookie_alone_is_refused() {
    let req = Request::get("/api/v1/apps")
        .header(header::COOKIE, "__Host-qalaa_session=abc")
        .body(Body::empty())
        .unwrap();
    let (s, _, j) = call(app(state()), req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_error(&j, "bearer_required");
}

#[tokio::test]
async fn a_token_of_the_wrong_shape_is_refused_without_a_lookup() {
    for value in [
        "Bearer abc".to_owned(),
        "Basic dXNlcjpwYXNz".to_owned(),
        // A session id or invite token has the right length but not the qlk_ prefix.
        format!("Bearer {}", qalaa_core::auth::token::new_token().unwrap()),
    ] {
        let req = Request::get("/api/v1/apps")
            .header(header::AUTHORIZATION, value)
            .body(Body::empty())
            .unwrap();
        let (s, _, j) = call(app(state()), req).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_error(&j, "unauthorized");
    }
}

#[tokio::test]
async fn a_write_needs_no_csrf_token_but_does_need_a_bearer() {
    // The panel's CSRF layer would answer 403 here. The API answers for itself.
    let id = Uuid::new_v4();
    let req = Request::post(format!("/api/v1/apps/{id}/deploy"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"digest":"sha256:00"}"#))
        .unwrap();
    let (s, _, j) = call(app(state()), req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_error(&j, "unauthorized");
}

#[tokio::test]
async fn the_logs_route_and_the_name_filter_need_a_bearer() {
    let id = Uuid::new_v4();
    for path in [
        format!("/api/v1/apps/{id}/logs?tail=10"),
        "/api/v1/apps?name=web".to_owned(),
    ] {
        let (s, _, j) = call(
            app(state()),
            Request::get(path).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert_error(&j, "unauthorized");
    }
}

#[tokio::test]
async fn router_errors_use_the_same_shape() {
    let (s, _, j) = call(
        app(state()),
        Request::get("/api/v1/nope").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_error(&j, "not_found");

    let (s, h, j) = call(
        app(state()),
        Request::put("/api/v1/apps").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert!(h.contains_key(header::ALLOW));
    assert_error(&j, "method_not_allowed");
}

#[tokio::test]
async fn the_panel_keeps_its_own_404_and_csrf() {
    let (s, h, _) = call(
        app(state()),
        Request::get("/no-such-page").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(
        h.get(header::CONTENT_TYPE)
            .is_none_or(|v| !v.to_str().unwrap().starts_with("application/json"))
    );
    let req = Request::post("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("username=a&password=b"))
        .unwrap();
    assert_eq!(
        app(state()).oneshot(req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn failed_attempts_are_limited_per_address() {
    let router = app(state());
    for _ in 0..20 {
        let req = Request::get("/api/v1/apps")
            .header(header::AUTHORIZATION, "Bearer nope")
            .body(Body::empty())
            .unwrap();
        let (s, _, _) = call(router.clone(), req).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let req = Request::get("/api/v1/apps")
        .header(header::AUTHORIZATION, "Bearer nope")
        .body(Body::empty())
        .unwrap();
    let (s, _, j) = call(router, req).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_error(&j, "rate_limited");
}

#[test]
fn a_generated_token_passes_the_same_parser_the_api_uses() {
    let g = api_token::generate().unwrap();
    assert_eq!(
        api_token::parse_bearer(&format!("Bearer {}", g.secret)),
        Some(g.secret.as_str())
    );
}

fn full_session(role: Role) -> Ctx {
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

#[tokio::test]
async fn a_viewer_cannot_open_or_use_the_token_page() {
    let id = Uuid::new_v4();
    for req in [
        Request::get("/settings/tokens")
            .body(Body::empty())
            .unwrap(),
        Request::post("/settings/tokens")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("name=ci&role=viewer&expires=never"))
            .unwrap(),
        Request::post(format!("/settings/tokens/{id}/revoke"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::empty())
            .unwrap(),
    ] {
        let router = routes()
            .layer(Extension(full_session(Role::Viewer)))
            .with_state(state());
        assert_eq!(
            router.oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn an_anonymous_visitor_is_sent_to_login_from_the_token_page() {
    let resp = app(state())
        .oneshot(
            Request::get("/settings/tokens")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/login");
}

#[tokio::test]
async fn an_unknown_address_is_answered_in_the_visitors_language() {
    for (accept, lang, dir) in [("en", "en", "ltr"), ("ar", "ar", "rtl")] {
        let req = Request::get("/no-such-page")
            .header(header::ACCEPT_LANGUAGE, accept)
            .body(Body::empty())
            .unwrap();
        let resp = app(state()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&body);
        assert!(
            html.contains(&format!("lang=\"{lang}\" dir=\"{dir}\"")),
            "{html}"
        );
        assert!(html.contains("href=\"/\""), "a way home");
    }
}
