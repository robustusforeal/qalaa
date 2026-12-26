#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Demo mode refuses every write route. The list of write routes is read from the router
//! source (every `.route(` under `src/web`), so a new POST route is covered the moment it
//! is added. No database: the demo gate answers before anything reads the pool.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use qalaa_core::auth::crypto::SecretBox;
use qalaa_web::web::{AppState, Config, app};
use tower::ServiceExt;

mod common_routes;

/// Paths a demo visitor may POST to.
const ALLOWED: [&str; 3] = ["/login", "/logout", "/demo/enter"];

struct Route {
    path: String,
    writes: bool,
}

fn routes_in(src: &str, prefix: &str) -> Vec<Route> {
    common_routes::calls(src)
        .into_iter()
        .map(|(path, handlers)| Route {
            path: format!("{prefix}{path}"),
            writes: ["post", "put", "delete", "patch"]
                .iter()
                .any(|v| common_routes::has(&handlers, v)),
        })
        .collect()
}

fn all_routes() -> Vec<Route> {
    let mut v = routes_in(&common_routes::panel(), "");
    v.extend(routes_in(&common_routes::hooks(), ""));
    v.extend(routes_in(&common_routes::api(), "/api/v1"));
    v
}

fn concrete(path: &str) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some(a) = rest.find('{') {
        out.push_str(&rest[..a]);
        out.push_str("00000000-0000-0000-0000-000000000000");
        rest = &rest[rest.find('}').unwrap() + 1..];
    }
    out.push_str(rest);
    out
}

fn demo_app() -> axum::Router {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy("postgres://nobody:none@127.0.0.1:1/none")
        .expect("lazy pool");
    let cfg = Config {
        demo: true,
        ..Config::default()
    };
    let vault =
        SecretBox::from_key_bytes(&qalaa_core::auth::token::random_bytes::<32>().unwrap()).unwrap();
    app(AppState::new(pool, vault, cfg))
}

async fn send(method: Method, path: &str) -> (StatusCode, String) {
    // A fresh app each time: the per-address limit is not what is under test here.
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, "qalaa_lang=en")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::empty())
        .unwrap();
    let resp = demo_app().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[test]
fn the_route_reader_finds_the_routes() {
    let writes = all_routes().iter().filter(|r| r.writes).count();
    assert!(
        writes >= 60,
        "only {writes} write routes found: the parser broke"
    );
}

#[tokio::test]
async fn every_write_route_answers_disabled_in_the_demo() {
    for r in all_routes().iter().filter(|r| r.writes) {
        if ALLOWED.contains(&r.path.as_str()) {
            continue;
        }
        let path = concrete(&r.path);
        let (status, body) = send(Method::POST, &path).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "POST {path}");
        if path.starts_with("/api/") {
            assert!(body.contains("demo_disabled"), "POST {path}: {body}");
        } else {
            assert!(body.contains("Disabled in the demo"), "POST {path}: {body}");
        }
    }
}

#[tokio::test]
async fn other_write_methods_are_refused_on_every_route() {
    for r in all_routes() {
        let path = concrete(&r.path);
        for m in [Method::PUT, Method::DELETE, Method::PATCH] {
            let (status, _) = send(m.clone(), &path).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{m} {path}");
        }
    }
}

#[tokio::test]
async fn sockets_and_key_creation_are_refused_as_reads() {
    for r in all_routes()
        .iter()
        .filter(|r| r.path.ends_with("/ws") || r.path == "/servers/key")
    {
        let (status, _) = send(Method::GET, &concrete(&r.path)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "GET {}", r.path);
    }
    // And there is at least one of each kind to refuse.
    let paths: Vec<String> = all_routes().into_iter().map(|r| r.path).collect();
    assert!(paths.iter().any(|p| p == "/apps/{id}/logs/ws"));
    assert!(paths.iter().any(|p| p == "/terminal/{id}/{name}/ws"));
}

#[tokio::test]
async fn the_three_allowed_posts_get_past_the_gate() {
    for p in ALLOWED {
        let (_, body) = send(Method::POST, p).await;
        assert!(!body.contains("Disabled in the demo"), "{p}");
    }
}
