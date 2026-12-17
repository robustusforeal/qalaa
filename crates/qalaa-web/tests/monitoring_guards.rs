#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Role, origin and CSRF guards of the monitoring pages, the webhook settings and the
//! container terminal. They need no database: the pool is lazy and points nowhere, so a
//! request that passes a gate fails later with 500 and one that is refused answers 403
//! (or 401, or a redirect) before any query.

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

const HOST: &str = "panel.example:443";
const ORIGIN: &str = "https://panel.example:443";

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

fn ws(path: &str, origin: Option<&str>) -> Request<Body> {
    let mut r = Request::get(path)
        .header(header::HOST, HOST)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", Uuid::new_v4().simple().to_string());
    if let Some(o) = origin {
        r = r.header(header::ORIGIN, o);
    }
    r.body(Body::empty()).unwrap()
}

async fn status(router: axum::Router, req: Request<Body>) -> StatusCode {
    router.oneshot(req).await.unwrap().status()
}

fn terminal_reads(id: Uuid) -> Vec<String> {
    vec![
        "/terminal".into(),
        format!("/terminal/{id}"),
        format!("/terminal/{id}/web-1"),
        "/terminal-sessions".into(),
        format!("/terminal-sessions/{id}"),
        format!("/terminal-sessions/{id}/cast"),
    ]
}

fn ws_path(id: Uuid) -> String {
    format!("/terminal/{id}/web-1/ws?cols=100&rows=30")
}

#[tokio::test]
async fn only_the_owner_gets_past_the_terminal_pages() {
    let id = Uuid::new_v4();
    for role in [Role::Admin, Role::Viewer] {
        for path in terminal_reads(id) {
            assert_eq!(
                status(as_role(role), get(&path)).await,
                StatusCode::FORBIDDEN,
                "{role:?} {path}"
            );
        }
        assert_eq!(
            status(
                as_role(role),
                post("/terminal/reauth", "password=x&next=/terminal")
            )
            .await,
            StatusCode::FORBIDDEN,
            "{role:?} reauth"
        );
    }
    for path in terminal_reads(id) {
        // The Owner passes the role gate and then meets the database, which is not there.
        let s = status(as_role(Role::Owner), get(&path)).await;
        assert_ne!(s, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
    }
}

#[tokio::test]
async fn only_the_owner_gets_past_the_recording_delete() {
    let path = format!("/terminal-sessions/{}/delete", Uuid::new_v4());
    for role in [Role::Admin, Role::Viewer] {
        assert_eq!(
            status(as_role(role), post(&path, "csrf=t")).await,
            StatusCode::FORBIDDEN,
            "{role:?}"
        );
    }
    // The Owner passes the role gate and then meets the database, which is not there.
    let s = status(as_role(Role::Owner), post(&path, "csrf=t")).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn the_websocket_upgrade_is_owner_only_and_checks_the_origin() {
    let id = Uuid::new_v4();
    let good = ws_path(id);
    // Not the Owner: refused before anything else, even with a perfect handshake.
    for role in [Role::Admin, Role::Viewer] {
        assert_eq!(
            status(as_role(role), ws(&good, Some(ORIGIN))).await,
            StatusCode::FORBIDDEN,
            "{role:?}"
        );
    }
    // The Owner, with a bad handshake: refused before the database is asked anything.
    let cases = [
        ("no Origin", good.clone(), None),
        ("another site", good.clone(), Some("https://evil.example")),
        ("null Origin", good.clone(), Some("null")),
    ];
    for (name, path, origin) in cases {
        assert_eq!(
            status(as_role(Role::Owner), ws(&path, origin)).await,
            StatusCode::FORBIDDEN,
            "{name}"
        );
    }
    // A good handshake from the Owner reaches the re-authentication check. With no
    // database that fails closed: it is never an upgrade.
    let s = status(as_role(Role::Owner), ws(&good, Some(ORIGIN))).await;
    assert_ne!(s, StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn a_visitor_with_no_session_cannot_reach_the_terminal_or_upgrade() {
    let id = Uuid::new_v4();
    for path in terminal_reads(id) {
        let resp = app(state()).oneshot(get(&path)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(resp.headers()[header::LOCATION], "/login");
    }
    let resp = app(state())
        .oneshot(ws(&ws_path(id), Some(ORIGIN)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn the_terminal_script_is_served_as_a_script_that_cannot_be_sniffed() {
    let resp = app(state())
        .oneshot(get("/terminal/term.js"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    assert_eq!(resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&body).contains("textContent"));
}

fn writes(id: Uuid) -> Vec<(String, String)> {
    vec![
        (
            "/monitoring/rules".into(),
            "metric=cpu_pct&op=gt&threshold=90&for_minutes=5&severity=warning&cooldown_minutes=30&scope=all".into(),
        ),
        (format!("/monitoring/rules/{id}/toggle"), "on=0".into()),
        (format!("/monitoring/rules/{id}/delete"), String::new()),
    ]
}

fn owner_writes() -> Vec<(String, String)> {
    vec![
        (
            "/alerts/webhook".into(),
            "url=https://hooks.example.com/x&enabled=1".into(),
        ),
        ("/alerts/webhook/test".into(), String::new()),
        ("/alerts/webhook/delete".into(), String::new()),
    ]
}

#[tokio::test]
async fn a_viewer_reads_monitoring_but_cannot_change_rules_or_the_webhook() {
    let id = Uuid::new_v4();
    for (path, body) in writes(id).into_iter().chain(owner_writes()) {
        assert_eq!(
            status(as_role(Role::Viewer), post(&path, &body)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    for path in ["/monitoring", "/monitoring/rules", "/monitoring/history"] {
        assert_ne!(
            status(as_role(Role::Viewer), get(path)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    assert_eq!(
        status(as_role(Role::Viewer), get("/alerts")).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn an_admin_edits_rules_but_only_the_owner_touches_the_webhook() {
    let id = Uuid::new_v4();
    for (path, body) in writes(id) {
        assert_ne!(
            status(as_role(Role::Admin), post(&path, &body)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    for (path, body) in owner_writes() {
        assert_eq!(
            status(as_role(Role::Admin), post(&path, &body)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
        assert_ne!(
            status(as_role(Role::Owner), post(&path, &body)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

#[tokio::test]
async fn every_new_form_is_protected_by_the_csrf_token() {
    let id = Uuid::new_v4();
    let mut all = writes(id);
    all.extend(owner_writes());
    all.push((
        "/terminal/reauth".into(),
        "password=x&next=/terminal".into(),
    ));
    for (path, body) in all {
        let resp = app(state()).oneshot(post(&path, &body)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
    }
}
