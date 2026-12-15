#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Role guard of container adoption. It needs no database: the pool is lazy and points
//! nowhere, so a request that passes the gate fails with 500 and one that is refused
//! answers 403 before any query.

use std::time::Duration;

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::store::{SessionInfo, Stage};
use qalaa_web::web::{AppState, Authed, Config, Ctx, routes};
use tower::ServiceExt;
use uuid::Uuid;

fn as_role(role: Role) -> axum::Router {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy("postgres://nobody:none@127.0.0.1:1/none")
        .expect("lazy pool");
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    let st = AppState::new(
        pool,
        SecretBox::from_key_bytes(&key).unwrap(),
        Config::default(),
    );
    let cx = Ctx {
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
    };
    routes().layer(Extension(cx)).with_state(st)
}

fn adopt(server: Uuid) -> Request<Body> {
    Request::post(format!("/servers/{server}/containers/adopt"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("container=web&image=evil&digest=sha256%3Aff"))
        .unwrap()
}

#[tokio::test]
async fn a_viewer_cannot_adopt_a_container() {
    let r = as_role(Role::Viewer).oneshot(adopt(Uuid::new_v4())).await;
    assert_eq!(r.unwrap().status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_admin_passes_the_gate_like_for_creating_an_app() {
    // The lazy pool is unreachable, so getting past the role check shows as 500, not 403.
    let r = as_role(Role::Admin).oneshot(adopt(Uuid::new_v4())).await;
    assert_eq!(r.unwrap().status(), StatusCode::INTERNAL_SERVER_ERROR);
}
