#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Permissions per app, through the real routes and without a database: a user limited to
//! one app gets 404 for every route family of another app and 403 for every page that is not
//! named as safe, before any handler runs. The pool points nowhere, so a request that gets
//! past the gate ends in a 500 (it cannot read anything), which is how "allowed" shows here.

use std::time::Duration;

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::auth::scope::AppScope;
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
    AppState::new(
        pool,
        SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap()).unwrap(),
        Config::default(),
    )
}

fn ctx(role: Role, scope: AppScope) -> Ctx {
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
                scope,
            },
        }),
    }
}

fn get(path: &str) -> Request<Body> {
    Request::get(path).body(Body::empty()).unwrap()
}

fn form_post(path: &str, body: &str) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn post(path: &str) -> Request<Body> {
    form_post(path, "x=1")
}

async fn status(role: Role, scope: AppScope, req: Request<Body>) -> StatusCode {
    routes()
        .layer(Extension(ctx(role, scope)))
        .with_state(state())
        .oneshot(req)
        .await
        .unwrap()
        .status()
}

/// Every route that takes an app id, by family.
fn app_routes(id: Uuid) -> Vec<Request<Body>> {
    let g = |p: &str| get(&format!("/apps/{id}{p}"));
    let p = |p: &str| post(&format!("/apps/{id}{p}"));
    vec![
        // pages
        g(""),
        g("/builds"),
        g("/previews"),
        g("/progress"),
        g("/move"),
        // logs and the log socket
        g("/logs"),
        g("/logs/ws"),
        // usage
        g("/usage"),
        // actions
        p("/deploy"),
        p("/rollback"),
        p("/rollout/share"),
        p("/rollout/promote"),
        p("/rollout/abort"),
        p("/promote"),
        p("/secrets"),
        p("/secrets/delete"),
        p("/domains"),
        p("/proxy/apply"),
        p("/proxy/mode"),
        p("/jobs"),
        p("/limits"),
        p("/health"),
        p("/maintenance"),
        p("/auto-rollback"),
        p("/deploy-policy"),
        p("/scan-policy"),
        p("/builds/run"),
        p(&format!("/builds/{id}/cancel")),
        p("/builds/settings"),
        p("/previews/settings"),
        p("/previews/1/remove"),
        p("/move"),
        p(&format!("/approvals/{id}/approve")),
        p(&format!("/domains/{id}/remove")),
        p(&format!("/domains/{id}/dns")),
        p(&format!("/jobs/{id}/run")),
    ]
}

#[tokio::test]
async fn a_limited_user_gets_404_for_every_route_family_of_another_app() {
    let (mine, other) = (Uuid::new_v4(), Uuid::new_v4());
    for role in [Role::Admin, Role::Viewer] {
        for req in app_routes(other) {
            let path = req.uri().path().to_owned();
            let s = status(role, AppScope::Only(vec![mine]), req).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{role:?} {path}");
        }
    }
}

#[tokio::test]
async fn an_empty_limit_reaches_no_app_at_all() {
    for req in app_routes(Uuid::new_v4()) {
        let path = req.uri().path().to_owned();
        let s = status(Role::Admin, AppScope::Only(Vec::new()), req).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn the_chosen_app_passes_the_gate_and_the_role_still_applies() {
    let mine = Uuid::new_v4();
    let scope = || AppScope::Only(vec![mine]);
    // Past the gate and past the role check, then the handler meets the dead database.
    let s = status(Role::Admin, scope(), get(&format!("/apps/{mine}/logs"))).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    // A viewer is still a viewer: no deploy, and no logs, on the chosen app either.
    let s = status(
        Role::Viewer,
        scope(),
        form_post(
            &format!("/apps/{mine}/deploy"),
            "digest=sha256:x&key=abcdefgh",
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let s = status(Role::Viewer, scope(), get(&format!("/apps/{mine}/logs"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_user_without_a_limit_is_not_touched_by_the_gate() {
    let other = Uuid::new_v4();
    let s = status(
        Role::Admin,
        AppScope::Unlimited,
        get(&format!("/apps/{other}/logs")),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::INTERNAL_SERVER_ERROR,
        "the dead database, not the gate"
    );
}

#[tokio::test]
async fn every_page_that_is_not_named_safe_is_closed_to_a_limited_user() {
    let id = Uuid::new_v4();
    let pages = [
        format!("/servers/{id}/containers"),
        format!("/servers/{id}/cleanup"),
        "/terminal".to_owned(),
        format!("/terminal/{id}/web"),
        format!("/terminal/{id}/web/ws"),
        "/terminal-sessions".to_owned(),
        "/backups".to_owned(),
        "/databases".to_owned(),
        "/monitoring".to_owned(),
        "/monitoring/rules".to_owned(),
        "/activity".to_owned(),
        "/alerts".to_owned(),
        "/users".to_owned(),
        format!("/users/{id}/apps"),
        "/registries".to_owned(),
        "/projects".to_owned(),
        format!("/projects/{id}"),
        "/settings/update".to_owned(),
        "/integrations/webhooks".to_owned(),
        "/status".to_owned(),
        "/home".to_owned(),
        "/apps/new".to_owned(),
        "/apps/import".to_owned(),
        "/workspace".to_owned(),
        "/apps/templates".to_owned(),
        "/settings/appearance".to_owned(),
        "/settings/dns".to_owned(),
    ];
    for p in pages {
        let s = status(Role::Admin, AppScope::Only(vec![id]), get(&p)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    }
    for p in [
        "/apps/new",
        "/servers/new",
        "/alerts/test",
        "/users/invite",
        "/workspace/plan",
        "/workspace/apply",
        "/projects",
        "/settings/update",
        "/settings/update/apply",
        "/settings/update/history",
    ] {
        let s = status(Role::Admin, AppScope::Only(vec![id]), post(p)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    }
    for p in [
        format!("/projects/{id}/environments"),
        format!("/projects/{id}/assign"),
    ] {
        let s = status(Role::Admin, AppScope::Only(vec![id]), post(&p)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{p}");
    }
}

#[tokio::test]
async fn the_front_page_of_a_limited_user_is_the_app_list() {
    let resp = routes()
        .layer(Extension(ctx(Role::Admin, AppScope::Only(Vec::new()))))
        .with_state(state())
        .oneshot(get("/"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/apps");
}

#[tokio::test]
async fn the_owner_is_never_limited_by_the_gate() {
    // An owner session carries no limit (the panel refuses to set one); the gate lets every
    // path through for it.
    let s = status(Role::Owner, AppScope::Unlimited, get("/users")).await;
    assert_eq!(
        s,
        StatusCode::INTERNAL_SERVER_ERROR,
        "the dead database, not the gate"
    );
}
