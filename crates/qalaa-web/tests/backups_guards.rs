#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Role and CSRF guards of the backup pages. They need no database: the pool is lazy and
//! points nowhere, so a request that passes the gate fails with 500 and one that is
//! refused answers 403 before any query.

use std::time::Duration;

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::store::{SessionInfo, Stage};
use qalaa_web::web::{AppState, Authed, Config, Ctx, app, routes};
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

fn as_role(role: Role) -> axum::Router {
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
    routes().layer(Extension(cx)).with_state(state())
}

fn post(path: &str, body: &str) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}

async fn status(router: axum::Router, req: Request<Body>) -> StatusCode {
    router.oneshot(req).await.unwrap().status()
}

fn writes(id: Uuid) -> Vec<(String, String)> {
    vec![
        (
            "/backups/targets".into(),
            format!("app={id}&server={id}&name=a&kind=postgres&frequency=daily&retention=3"),
        ),
        (format!("/backups/targets/{id}/run"), String::new()),
        (format!("/backups/targets/{id}/drill"), String::new()),
        (format!("/backups/targets/{id}/remove"), String::new()),
        (format!("/backups/targets/{id}/pause"), String::new()),
        (format!("/backups/targets/{id}/resume"), String::new()),
        (
            format!("/backups/targets/{id}/edit"),
            "frequency=daily&retention=7".to_owned(),
        ),
        (
            "/backups/storage".into(),
            "endpoint=https://s3.example.org&region=us-east-1&bucket=qalaa".into(),
        ),
        ("/backups/audit/run".into(), String::new()),
    ]
}

#[tokio::test]
async fn a_viewer_reads_but_cannot_change_anything() {
    let id = Uuid::new_v4();
    for (path, body) in writes(id) {
        assert_eq!(
            status(as_role(Role::Viewer), post(&path, &body)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    // reading passes the gate (then fails on the lazy pool), it is never a 403
    for path in ["/backups", "/backups/storage", "/backups/audit"] {
        assert_ne!(
            status(as_role(Role::Viewer), get(path)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

#[tokio::test]
async fn an_admin_may_write_but_only_the_owner_downloads() {
    let id = Uuid::new_v4();
    for (path, body) in writes(id) {
        assert_ne!(
            status(as_role(Role::Admin), post(&path, &body)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let download = format!("/backups/files/{id}/download");
    for role in [Role::Admin, Role::Viewer] {
        assert_eq!(
            status(as_role(role), get(&download)).await,
            StatusCode::FORBIDDEN
        );
    }
    assert_ne!(
        status(as_role(Role::Owner), get(&download)).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn only_the_owner_reaches_the_restore_pages() {
    let id = Uuid::new_v4();
    let page = format!("/backups/files/{id}/restore");
    for role in [Role::Admin, Role::Viewer] {
        assert_eq!(
            status(as_role(role), get(&page)).await,
            StatusCode::FORBIDDEN,
            "{role:?} GET"
        );
        assert_eq!(
            status(as_role(role), post(&page, "confirm=shop")).await,
            StatusCode::FORBIDDEN,
            "{role:?} POST"
        );
    }
    // the Owner passes the role gate; the lazy pool then fails the re-authentication
    // lookup with a 500, which is also "no restore was started"
    for req in [get(&page), post(&page, "confirm=shop")] {
        assert_eq!(
            status(as_role(Role::Owner), req).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}

#[tokio::test]
async fn the_restore_form_needs_the_csrf_token() {
    let id = Uuid::new_v4();
    let resp = app(state())
        .oneshot(post(
            &format!("/backups/files/{id}/restore"),
            "confirm=shop",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn every_backup_form_is_protected_by_the_csrf_token() {
    let id = Uuid::new_v4();
    for (path, body) in writes(id) {
        let resp = app(state()).oneshot(post(&path, &body)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
    }
}
