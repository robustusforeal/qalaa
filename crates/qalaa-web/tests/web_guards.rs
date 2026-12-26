#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Guards that need no database: CSRF, same-origin, redirects for anonymous visitors
//! and server-side authorization by role. The pool is lazy and points nowhere, so any
//! accidental query would fail the test instead of passing silently.

use std::time::Duration;

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use qalaa_core::auth::crypto::SecretBox;
use qalaa_core::i18n::Locale;
use qalaa_core::role::Role;
use qalaa_core::store::{SessionInfo, Stage};
use qalaa_web::web::{AppState, Authed, Config, Ctx, app, parent_page, routes};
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

fn ctx_as(role: Role) -> Ctx {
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

fn post(path: &str, body: &str) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

async fn status(router: axum::Router, req: Request<Body>) -> StatusCode {
    router.oneshot(req).await.unwrap().status()
}

fn as_role(role: Role) -> axum::Router {
    routes().layer(Extension(ctx_as(role))).with_state(state())
}

#[tokio::test]
async fn csrf_rejects_a_post_without_a_token() {
    let s = status(app(state()), post("/login", "username=a&password=b")).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn csrf_rejects_a_wrong_token_even_with_the_cookie() {
    let req = Request::post("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, "__Host-qalaa_csrf=right-token")
        .body(Body::from("username=a&password=b&csrf=wrong-token"))
        .unwrap();
    assert_eq!(status(app(state()), req).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cross_origin_post_is_rejected_before_anything_else() {
    let req = Request::post("/login")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::HOST, "panel.example")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::COOKIE, "__Host-qalaa_csrf=tok")
        .body(Body::from("csrf=tok"))
        .unwrap();
    assert_eq!(status(app(state()), req).await, StatusCode::FORBIDDEN);
}

/// The POST routes that sit outside the CSRF middleware, each with the reason. This is the
/// only place such a route may be listed.
const CSRF_EXEMPT: &[(&str, &str)] = &[
    (
        "/hooks/git/{app}",
        "a git host sends no cookie; the handler checks the HMAC signature itself",
    ),
    (
        "/api/v1/apps/{id}/deploy",
        "bearer token only; cookie sessions are refused",
    ),
    (
        "/api/v1/apps/{id}/rollback",
        "bearer token only; cookie sessions are refused",
    ),
];

const PANEL_SRC: &str = include_str!("../src/web/mod.rs");
const API_SRC: &str = include_str!("../src/web/api.rs");

/// Every path that `fn <func>` of the source `src` registers with a POST handler. Axum cannot
/// list its routes, so they are read from the source: a new POST route is found without
/// anyone having to remember this test.
fn post_paths(src: &str, func: &str) -> Vec<String> {
    let head = format!("pub fn {func}() -> Router<AppState> {{");
    let start = src
        .find(&head)
        .unwrap_or_else(|| panic!("{func} not found"));
    let body = &src[start..];
    let body = &body[..body.find("\n}").expect("end of the function")];
    let mut out = Vec::new();
    for (at, _) in body.match_indices(".route(") {
        let open = at + ".route".len();
        let mut depth = 0usize;
        let end = body[open..]
            .char_indices()
            .find_map(|(i, c)| {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(open + i);
                        }
                    }
                    _ => {}
                }
                None
            })
            .expect("closing parenthesis of a route");
        let call = &body[open..=end];
        let (_, rest) = call.split_once('"').expect("route path");
        let (path, handlers) = rest.split_once('"').expect("route path end");
        let is_post = handlers
            .match_indices("post(")
            .any(|(i, _)| !handlers[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_'));
        if is_post {
            out.push(path.to_owned());
        }
    }
    out
}

/// Every path `fn routes` serves with GET.
fn get_paths(src: &str) -> Vec<String> {
    let body = &src[src.find("pub fn routes()").expect("routes")..];
    let body = &body[..body.find("\n}").expect("end of the function")];
    body.split(".route(")
        .skip(1)
        .filter_map(|call| {
            let (_, rest) = call.split_once('"')?;
            let (path, handlers) = rest.split_once('"')?;
            handlers
                .match_indices("get(")
                .any(|(i, _)| !handlers[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
                .then(|| path.to_owned())
        })
        .collect()
}

/// `/apps/{id}/deploy` to `/apps/x/deploy`.
fn concrete(path: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for c in path.chars() {
        match c {
            '{' => {
                skipping = true;
                out.push('x');
            }
            '}' => skipping = false,
            _ if !skipping => out.push(c),
            _ => {}
        }
    }
    out
}

#[tokio::test]
async fn every_post_route_refuses_a_request_without_a_valid_csrf_token() {
    let paths = post_paths(PANEL_SRC, "routes");
    assert!(
        paths.len() > 50 && paths.iter().any(|p| p == "/login"),
        "the route reader found {} POST routes",
        paths.len()
    );
    let router = app(state());
    let form = |path: &str| {
        Request::post(concrete(path))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
    };
    let mut leaks = Vec::new();
    for path in &paths {
        let requests = [
            ("no token", form(path).body(Body::from("a=b")).unwrap()),
            (
                "wrong token",
                form(path)
                    .header(header::COOKIE, "__Host-qalaa_csrf=right-token")
                    .body(Body::from("csrf=wrong-token"))
                    .unwrap(),
            ),
            (
                "cross-origin",
                form(path)
                    .header(header::HOST, "panel.example")
                    .header(header::ORIGIN, "https://evil.example")
                    .header(header::COOKIE, "__Host-qalaa_csrf=tok")
                    .body(Body::from("csrf=tok"))
                    .unwrap(),
            ),
        ];
        for (case, req) in requests {
            let got = status(router.clone(), req).await;
            if got != StatusCode::FORBIDDEN {
                leaks.push(format!("{path} ({case}) answered {got}"));
            }
        }
    }
    assert!(leaks.is_empty(), "POST routes without CSRF: {leaks:#?}");
}

#[test]
fn only_the_documented_post_routes_skip_the_csrf_middleware() {
    let mut outside = post_paths(PANEL_SRC, "hook_routes");
    // The API router is nested under /api/v1 by `app()`.
    outside.extend(
        post_paths(API_SRC, "routes")
            .iter()
            .map(|p| format!("/api/v1{p}")),
    );
    let documented: Vec<&str> = CSRF_EXEMPT.iter().map(|(p, _)| *p).collect();
    assert_eq!(
        outside.iter().map(String::as_str).collect::<Vec<_>>(),
        documented,
        "a POST route outside the CSRF middleware must be listed in CSRF_EXEMPT with a reason"
    );
    assert!(CSRF_EXEMPT.iter().all(|(_, why)| !why.is_empty()));
}

#[tokio::test]
async fn anonymous_visitor_is_sent_to_login() {
    let resp = app(state())
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/login");
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        resp.headers()[header::STRICT_TRANSPORT_SECURITY],
        "max-age=31536000"
    );
}

#[tokio::test]
async fn viewer_gets_403_on_every_write() {
    let id = Uuid::new_v4();
    let writes = [
        (
            "/servers/confirm".to_owned(),
            "name=a&host=h&port=22&user=u&key_path=/k&fingerprint=SHA256:x".to_owned(),
        ),
        (
            "/servers/new".to_owned(),
            "name=a&host=h&port=22&user=u&key_path=/k".to_owned(),
        ),
        (format!("/servers/{id}/remove"), String::new()),
        (
            format!("/servers/{id}/edit"),
            "host=h&port=22&user=u".to_owned(),
        ),
        (
            format!("/servers/{id}/edit/confirm"),
            "host=h&port=22&user=u&fingerprint=SHA256:x".to_owned(),
        ),
        (
            "/apps/new".to_owned(),
            format!("name=a&server={id}&repo=r&digest=x&port=80"),
        ),
        (
            format!("/apps/{id}/deploy"),
            "digest=sha256:x&key=abcdefgh".to_owned(),
        ),
        ("/users/invite".to_owned(), "role=viewer".to_owned()),
        (format!("/users/invites/{id}/revoke"), String::new()),
        (format!("/users/{id}/role"), "role=admin".to_owned()),
        (
            format!("/apps/{id}/rollback"),
            format!("deployment={id}&key=abcdefgh"),
        ),
        (
            format!("/apps/{id}/secrets"),
            "name=DB_PASSWORD&value=x".to_owned(),
        ),
        (
            format!("/apps/{id}/secrets/delete"),
            "name=DB_PASSWORD".to_owned(),
        ),
        (format!("/apps/{id}/restart"), "confirm=yes".to_owned()),
        ("/workspace/plan".to_owned(), "file=%7B%7D".to_owned()),
        (
            "/workspace/apply".to_owned(),
            "file=%7B%7D&digest=x".to_owned(),
        ),
        (
            format!("/apps/{id}/scan-policy"),
            "mode=warn&threshold=high".to_owned(),
        ),
        (format!("/apps/{id}/secrets/paste"), "text=A%3D1".to_owned()),
        (
            format!("/apps/{id}/secrets/paste/confirm"),
            "text=A%3D1".to_owned(),
        ),
        ("/alerts/test".to_owned(), String::new()),
        (
            format!("/apps/{id}/domains"),
            "host=app.example.com".to_owned(),
        ),
        (format!("/apps/{id}/domains/{id}/verify"), String::new()),
        (format!("/apps/{id}/domains/{id}/remove"), String::new()),
        (
            format!("/apps/{id}/domains/{id}/dns"),
            "record_id=r1&kind=A&content=c&target=d".to_owned(),
        ),
        ("/settings/dns".to_owned(), "token=t".to_owned()),
        ("/settings/dns/remove".to_owned(), String::new()),
        ("/settings/dns/check".to_owned(), String::new()),
        (format!("/apps/{id}/proxy/apply"), String::new()),
        (format!("/apps/{id}/proxy/mode"), "mode=caddy".to_owned()),
        (
            format!("/apps/{id}/builds/settings"),
            format!("repo=r&branch=main&builder={id}&timeout=600"),
        ),
        (
            format!("/apps/{id}/previews/settings"),
            "enabled=1&base=app.example.com".to_owned(),
        ),
        (format!("/apps/{id}/previews/1/remove"), String::new()),
        (format!("/apps/{id}/builds/{id}/cancel"), String::new()),
        (
            format!("/apps/{id}/builds/run"),
            "commit=abc&key=abcdefgh".to_owned(),
        ),
        (format!("/servers/{id}/builder"), "on=1".to_owned()),
        ("/registries".to_owned(), "host=ghcr.io".to_owned()),
        (format!("/registries/{id}/delete"), String::new()),
        ("/projects".to_owned(), "name=shop".to_owned()),
        (format!("/projects/{id}/environments"), "name=qa".to_owned()),
        (
            format!("/projects/{id}/assign"),
            format!("app={id}&environment={id}"),
        ),
        (
            format!("/apps/{id}/promote"),
            format!("target={id}&key=abcdefgh&confirm=yes"),
        ),
        ("/settings/update".to_owned(), "prereleases=yes".to_owned()),
        (
            "/settings/update/apply".to_owned(),
            "tag=v9.9.9&confirm=yes".to_owned(),
        ),
        ("/settings/update/cancel".to_owned(), String::new()),
        ("/settings/update/history".to_owned(), "days=90".to_owned()),
        ("/servers/key/new".to_owned(), "confirm=yes".to_owned()),
        ("/servers/key/test".to_owned(), String::new()),
        ("/servers/key/switch".to_owned(), "force=yes".to_owned()),
        ("/servers/key/discard".to_owned(), String::new()),
    ];
    for (path, body) in writes {
        assert_eq!(
            status(as_role(Role::Viewer), post(&path, &body)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    for path in [
        format!("/servers/{id}/edit").as_str(),
        "/servers/new",
        "/apps/new",
        "/apps/templates",
        "/apps/templates/whoami",
        "/apps/new?template=whoami",
    ] {
        assert_eq!(
            status(
                as_role(Role::Viewer),
                Request::get(path).body(Body::empty()).unwrap()
            )
            .await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

#[tokio::test]
async fn only_the_owner_may_rotate_the_panel_key() {
    for path in [
        "/servers/key/new",
        "/servers/key/test",
        "/servers/key/switch",
        "/servers/key/discard",
    ] {
        assert_eq!(
            status(as_role(Role::Admin), post(path, "confirm=yes")).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

#[tokio::test]
async fn a_restart_needs_the_confirmation() {
    let id = Uuid::new_v4();
    let st = state();
    let router = |role| {
        routes()
            .layer(Extension(ctx_as(role)))
            .with_state(st.clone())
    };
    let path = format!("/apps/{id}/restart");
    for role in [Role::Admin, Role::Owner] {
        assert_eq!(
            status(router(role), post(&path, "")).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
}

#[tokio::test]
async fn only_the_paste_routes_take_a_form_larger_than_64_kib_and_only_up_to_their_bound() {
    let id = Uuid::new_v4();
    let big = |path: String, encoded_bytes: usize| {
        Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, "__Host-qalaa_csrf=tok")
            .body(Body::from(format!(
                "csrf=tok&text={}",
                "%26".repeat(encoded_bytes / 3)
            )))
            .unwrap()
    };
    // 90 000 bytes on the wire: 30 000 decoded, well inside the 64 KiB paste cap.
    for path in ["secrets/paste", "secrets/paste/confirm"] {
        let s = status(app(state()), big(format!("/apps/{id}/{path}"), 90_000)).await;
        assert_ne!(s, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        let s = status(app(state()), big(format!("/apps/{id}/{path}"), 210_000)).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{path} bound");
    }
    let s = status(app(state()), big(format!("/apps/{id}/restart"), 90_000)).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "other routes keep 64 KiB");
}

#[tokio::test]
async fn the_log_download_is_for_owner_and_admin_and_keeps_the_page_tail_cap() {
    let id = Uuid::new_v4();
    let get = |q: &str| {
        Request::get(format!("/apps/{id}/logs/download{q}"))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        status(as_role(Role::Viewer), get("")).await,
        StatusCode::FORBIDDEN
    );
    for role in [Role::Admin, Role::Owner] {
        assert_eq!(
            status(as_role(role), get("?tail=2001")).await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(as_role(role), get("?tail=abc")).await,
            StatusCode::BAD_REQUEST
        );
    }
}

#[tokio::test]
async fn the_webhook_needs_no_session_or_csrf_but_is_rate_limited_per_address() {
    let st = state();
    // An invalid app name is answered before any database work, still uses one slot, and
    // gets the same reply as a bad signature so app names cannot be enumerated.
    let call = || {
        let router = app(st.clone());
        async move {
            let req = Request::post("/hooks/git/BAD_NAME")
                .body(Body::empty())
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
            (status, body)
        }
    };
    for _ in 0..10 {
        let (status, body) = call().await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "no CSRF 403, no login");
        assert_eq!(&body[..], b"bad signature");
    }
    assert_eq!(call().await.0, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn every_role_may_read_the_build_pages_and_the_registry_list() {
    let id = Uuid::new_v4();
    // Reading is allowed for every role: the request passes the role gate and reaches the
    // lazy pool, so it fails with 500, never with 403.
    for role in [Role::Viewer, Role::Admin, Role::Owner] {
        for path in [format!("/apps/{id}/builds"), "/registries".to_owned()] {
            let req = Request::get(&path).body(Body::empty()).unwrap();
            assert_ne!(
                status(as_role(role), req).await,
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
    }
}

#[tokio::test]
async fn only_the_owner_reaches_the_panel_update() {
    for role in [Role::Admin, Role::Viewer] {
        let get = Request::get("/settings/update")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(as_role(role), get).await, StatusCode::FORBIDDEN);
        for (path, body) in [
            ("/settings/update", "prereleases=yes"),
            ("/settings/update/apply", "tag=v9.9.9&confirm=yes"),
            ("/settings/update/cancel", ""),
            ("/settings/update/history", "days=90"),
        ] {
            assert_eq!(
                status(as_role(role), post(path, body)).await,
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
    }
}

#[tokio::test]
async fn every_role_may_read_the_projects_pages() {
    let id = Uuid::new_v4();
    for role in [Role::Viewer, Role::Admin, Role::Owner] {
        for path in ["/projects".to_owned(), format!("/projects/{id}")] {
            let req = Request::get(&path).body(Body::empty()).unwrap();
            assert_ne!(
                status(as_role(role), req).await,
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
    }
}

#[tokio::test]
async fn only_the_owner_reaches_user_management() {
    let get = || Request::get("/users").body(Body::empty()).unwrap();
    assert_eq!(
        status(as_role(Role::Admin), get()).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(as_role(Role::Viewer), get()).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        status(as_role(Role::Admin), post("/users/invite", "role=viewer")).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn admin_changes_secrets_but_only_the_owner_reaches_the_alert_test() {
    let id = Uuid::new_v4();
    // Admin is allowed past the gate on a secret change and rollback, so these reach the
    // lazy pool and fail with 500. A 403 here would mean the role was refused.
    for (path, body) in [
        (
            format!("/apps/{id}/secrets"),
            "name=DB_PASSWORD&value=x".to_owned(),
        ),
        (
            format!("/apps/{id}/secrets/delete"),
            "name=DB_PASSWORD".to_owned(),
        ),
        (
            format!("/apps/{id}/rollback"),
            format!("deployment={id}&key=abcdefgh"),
        ),
        (
            format!("/apps/{id}/promote"),
            format!("target={id}&key=abcdefgh&confirm=yes"),
        ),
        ("/projects".to_owned(), "name=shop".to_owned()),
        (format!("/projects/{id}/environments"), "name=qa".to_owned()),
    ] {
        assert_ne!(
            status(as_role(Role::Admin), post(&path, &body)).await,
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    for role in [Role::Admin, Role::Viewer] {
        assert_eq!(
            status(as_role(role), post("/alerts/test", "")).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            status(
                as_role(role),
                Request::get("/alerts").body(Body::empty()).unwrap()
            )
            .await,
            StatusCode::FORBIDDEN
        );
    }
    let get = Request::get("/alerts").body(Body::empty()).unwrap();
    // The page now also reads the webhook settings, so with no database it is a 500.
    // What matters here is that the Owner is not refused.
    assert_ne!(
        status(as_role(Role::Owner), get).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn the_test_alert_is_refused_when_mail_is_not_configured() {
    let resp = as_role(Role::Owner)
        .oneshot(post("/alerts/test", ""))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn admin_may_open_the_add_server_form() {
    let req = Request::get("/servers/new").body(Body::empty()).unwrap();
    assert_eq!(status(as_role(Role::Admin), req).await, StatusCode::OK);
}

#[tokio::test]
async fn panel_key_page_is_for_managers_and_never_shows_the_private_key() {
    let get = || Request::get("/servers/key").body(Body::empty()).unwrap();
    assert_eq!(
        status(as_role(Role::Viewer), get()).await,
        StatusCode::FORBIDDEN
    );
    let dir = std::env::temp_dir().join(format!("qalaa-keypage-{}", Uuid::new_v4()));
    let key_path = dir.join("ssh").join("target_ed25519");
    let st = AppState::new(
        state().pool,
        SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap()).unwrap(),
        Config {
            ssh_key_path: key_path.clone(),
            ..Config::default()
        },
    );
    let page = |st: AppState| async move {
        let router = routes()
            .layer(Extension(ctx_as(Role::Admin)))
            .with_state(st);
        let resp = router.oneshot(get()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let b = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    };
    let first = page(st.clone()).await;
    assert!(first.contains("ssh-ed25519 "));
    assert!(first.contains("authorized_keys"));
    let private = std::fs::read_to_string(&key_path).unwrap();
    assert!(private.contains("PRIVATE KEY"));
    assert!(!first.contains("PRIVATE KEY"));
    let body_line = private.lines().nth(1).unwrap();
    assert!(!first.contains(body_line));
    // Second visit shows the same key: it is created once.
    assert!(page(st).await.contains("ssh-ed25519 "));
    assert_eq!(std::fs::read_to_string(&key_path).unwrap(), private);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn half_authenticated_session_cannot_reach_pages() {
    for (stage, enrolled, target) in [
        (Stage::Enrol, false, "/2fa/enrol"),
        (Stage::PasswordOk, true, "/2fa/verify"),
    ] {
        let mut cx = ctx_as(Role::Owner);
        if let Some(a) = cx.session.as_mut() {
            a.info.stage = stage;
            a.info.totp_enrolled = enrolled;
        }
        let router = routes().layer(Extension(cx)).with_state(state());
        let resp = router
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()[header::LOCATION],
            target,
            "only the pending page is reachable"
        );
    }
}

#[tokio::test]
async fn a_password_session_cannot_open_the_enrol_page() {
    let mut cx = ctx_as(Role::Owner);
    if let Some(a) = cx.session.as_mut() {
        a.info.stage = Stage::PasswordOk;
    }
    let router = routes().layer(Extension(cx)).with_state(state());
    let resp = router
        .oneshot(Request::get("/2fa/enrol").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(resp.headers()[header::LOCATION], "/2fa/verify");
}

#[tokio::test]
async fn admin_sees_the_template_list_with_links_to_the_prefilled_form() {
    let res = as_role(Role::Admin)
        .oneshot(Request::get("/apps/templates").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert!(html.contains("/apps/new?template=whoami") && html.contains("traefik/whoami"));
}

async fn admin_page(uri: &str) -> (StatusCode, String) {
    let res = as_role(Role::Admin)
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn any_signed_in_role_can_open_the_language_page() {
    for role in [Role::Viewer, Role::Admin, Role::Owner] {
        let res = as_role(role)
            .oneshot(
                Request::get("/settings/language")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(
            html.contains("name=\"language\"") && html.contains("action=\"/settings/language\"")
        );
        for l in Locale::ALL {
            assert!(html.contains(&format!("<option value=\"{}\"", l.code())));
        }
    }
}

#[tokio::test]
async fn the_store_filters_by_search_text_and_category() {
    let (s, html) = admin_page("/apps/templates?q=grafana").await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("/apps/new?template=grafana") && !html.contains("template=whoami"));
    // The databases are not apps of a category: a category filter hides them.
    let (_, html) = admin_page("/apps/templates?category=cms").await;
    assert!(html.contains("template=ghost") && html.contains("template=wordpress"));
    assert!(!html.contains("template=grafana") && !html.contains("/databases/new"));
    let (_, html) = admin_page("/apps/templates?q=zzzz-no-such-app").await;
    assert!(!html.contains("/apps/new?template="));
    // The text is escaped, not echoed raw.
    let (_, html) = admin_page("/apps/templates?q=%22%3Cscript%3E").await;
    assert!(!html.contains("<script>") && html.contains("&lt;script&gt;"));
}

#[tokio::test]
async fn the_info_page_of_an_app_shows_its_facts_and_links_to_the_install_form() {
    let (s, html) = admin_page("/apps/templates/umami").await;
    assert_eq!(s, StatusCode::OK);
    for want in [
        "ghcr.io/umami-software/umami:postgresql-v2.20.2",
        "https://github.com/umami-software/umami",
        "MIT",
        "DATABASE_URL",
        "/apps/new?template=umami",
    ] {
        assert!(html.contains(want), "{want}");
    }
    let (s, _) = admin_page("/apps/templates/no-such-app").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_favicon_is_served_and_the_policy_lets_pages_load_it() {
    let icon = app(state())
        .oneshot(Request::get("/favicon.svg").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(icon.status(), StatusCode::OK);
    assert_eq!(icon.headers()[header::CONTENT_TYPE], "image/svg+xml");
    let body = axum::body::to_bytes(icon.into_body(), 1 << 20)
        .await
        .unwrap();
    assert!(String::from_utf8(body.to_vec()).unwrap().contains("<svg"));

    let page = app(state())
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let csp = page.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains("img-src 'self'"), "{csp}");
}

async fn page_of(req: Request<Body>) -> (StatusCode, String) {
    let resp = app(state()).oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn a_refused_post_is_a_translated_page_with_a_way_on() {
    let en = |path: &str, body: String| {
        Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT_LANGUAGE, "en")
            .header(header::HOST, "panel.example")
            .header(header::REFERER, "http://panel.example/login?next=a")
            .body(Body::from(body))
            .unwrap()
    };
    // No session on a page that needs one: the session ended.
    let (s, html) = page_of(en("/apps/x/deploy", String::new())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(html.contains("Your session ended") && html.contains("href=\"/login\""));
    // A bad token on the sign-in form links back to it.
    let (s, html) = page_of(en("/login", String::new())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(html.contains("could not be accepted"), "{html}");
    assert!(html.contains("href=\"/login?next=a\""), "{html}");
    let (s, html) = page_of(en("/login", "a".repeat(2 << 20))).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(html.contains("larger than this form accepts"));
    // Arabic by default, and a foreign Referer is not linked.
    let req = Request::post("/login")
        .header(header::HOST, "panel.example")
        .header(header::REFERER, "http://evil.example/x")
        .body(Body::empty())
        .unwrap();
    let (s, html) = page_of(req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(html.contains("dir=\"rtl\"") && !html.contains("evil.example"));
}

#[test]
fn every_post_has_a_page_to_go_back_to() {
    let paths = post_paths(PANEL_SRC, "routes");
    let gets = get_paths(PANEL_SRC);
    let fits = |pattern: &str, path: &str| {
        let (a, b): (Vec<_>, Vec<_>) = (pattern.split('/').collect(), path.split('/').collect());
        a.len() == b.len()
            && a.iter()
                .zip(&b)
                .all(|(p, s)| p == s || (p.starts_with('{') && !s.is_empty()))
    };
    let lost: Vec<_> = paths
        .iter()
        .map(|p| (p, parent_page(&concrete(p))))
        .filter(|(_, back)| !gets.iter().any(|g| fits(g, back)))
        .collect();
    assert!(lost.is_empty(), "{lost:?}");
}
