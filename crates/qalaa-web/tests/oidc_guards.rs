#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Guards of the OpenID Connect pages. They need no database: the pool is lazy and points
//! nowhere, so a request that passes a gate fails later with 500 and a refused one answers
//! 403 (or a redirect to the login page) before any query.

use std::time::Duration;

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::store::{SessionInfo, Stage};
use qalaa_web::web::{AppState, Authed, Config, Ctx, routes};
use tower::ServiceExt;
use uuid::Uuid;

fn state() -> AppState {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy("postgres://nobody:none@127.0.0.1:1/none")
        .expect("lazy pool");
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    AppState::new(
        pool,
        SecretBox::from_key_bytes(&key).unwrap(),
        Config::default(),
    )
}

fn router(role: Option<Role>) -> axum::Router {
    let session = role.map(|role| Authed {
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
    });
    let cx = Ctx {
        locale: Locale::En,
        csrf: "t".into(),
        ip: "203.0.113.9".into(),
        side: Default::default(),
        session,
    };
    routes().layer(Extension(cx)).with_state(state())
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}

fn post(path: &str, body: &str) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

async fn status(role: Option<Role>, req: Request<Body>) -> StatusCode {
    router(role).oneshot(req).await.unwrap().status()
}

const FORM: &str = "enabled=1&issuer=https%3A%2F%2Flogin.example.com&client_id=c&client_secret=s\
    &scopes=openid&groups_claim=groups&default_role=viewer&domains=corp.example%3Aon&group_roles=";

#[tokio::test]
async fn only_the_owner_may_open_or_save_the_settings() {
    let email = format!("/users/{}/email", Uuid::new_v4());
    for role in [Role::Admin, Role::Viewer] {
        assert_eq!(
            status(Some(role), get("/settings/oidc")).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(Some(role), post("/settings/oidc", FORM)).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(Some(role), post(&email, "email=a%40corp.example")).await,
            StatusCode::FORBIDDEN
        );
    }
    // The Owner passes the gate and then meets the missing database.
    assert_ne!(
        status(Some(Role::Owner), get("/settings/oidc")).await,
        StatusCode::FORBIDDEN
    );
    assert_ne!(
        status(Some(Role::Owner), post("/settings/oidc", FORM)).await,
        StatusCode::FORBIDDEN
    );
    assert_ne!(
        status(Some(Role::Owner), post(&email, "email=a%40corp.example")).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_visitor_without_a_session_is_sent_to_the_login_page() {
    let r = router(None).oneshot(get("/settings/oidc")).await.unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()[header::LOCATION], "/login");
}

#[tokio::test]
async fn a_callback_without_the_flow_cookie_is_refused_and_says_nothing() {
    for q in [
        "code=abc&state=def",
        "error=access_denied&error_description=secret-reason",
        "",
    ] {
        let r = router(None)
            .oneshot(get(&format!("/login/oidc/callback?{q}")))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{q}");
        let cookies: Vec<_> = r
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        assert!(
            cookies
                .iter()
                .any(|c| c.starts_with("qalaa_oidc=;") && c.contains("Max-Age=0"))
        );
        assert!(
            !cookies
                .iter()
                .any(|c| c.starts_with("__Host-qalaa_session="))
        );
        let body =
            String::from_utf8(r.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(
            !body.contains("access_denied") && !body.contains("secret-reason"),
            "{q}"
        );
    }
}

#[tokio::test]
async fn starting_a_login_with_no_working_settings_never_redirects_anywhere() {
    let r = router(None).oneshot(get("/login/oidc")).await.unwrap();
    assert!(!r.status().is_redirection());
    assert!(r.headers().get(header::LOCATION).is_none());
}
