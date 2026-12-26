//! Demo mode (`QALAA_DEMO=1`): one outermost layer that makes the whole panel read only.
//! The rule lives on the server. Hidden buttons are a courtesy, not the guarantee.
//! See docs/demo.md.

use crate::html;
use crate::web::markup::Markup;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use qalaa_core::auth::ratelimit::Acquire;
use qalaa_core::i18n::{Locale, t};

use crate::web::ctx::{locale_of, pick_ip};
use crate::web::html::{esc, page};
use crate::web::state::AppState;

/// The only writes a demo visitor may make: sign in, sign out, and the demo entry button.
const ALLOWED_POSTS: [&str; 3] = ["/login", "/logout", "/demo/enter"];

/// Where the banner points.
const INSTALL_DOCS: &str = "https://github.com/robustusforeal/qalaa/blob/main/docs/install.md";

/// Pages cannot be bigger than this when the banner is added.
const MAX_PAGE: usize = 8 * 1024 * 1024;

/// True when the demo refuses this request. Fails closed: every method but a read is
/// refused unless it is on the short allow list, and the GET routes that open a socket or
/// write a file are refused too (WebSocket upgrades for the terminal and the log stream,
/// and the page that creates the panel's SSH key).
pub fn refuses(method: &Method, path: &str) -> bool {
    if path.ends_with("/ws") || path == "/servers/key" {
        return true;
    }
    match *method {
        Method::GET | Method::HEAD | Method::OPTIONS => false,
        Method::POST => !ALLOWED_POSTS.contains(&path),
        _ => true,
    }
}

fn refusal(locale: Locale, path: &str) -> Response {
    if path.starts_with("/api/") {
        let body = crate::web::api::error_json("demo_disabled", "Disabled in the demo.");
        return (StatusCode::FORBIDDEN, axum::Json(body)).into_response();
    }
    let body = html!(
        "<p role=\"alert\" class=\"err\">{}</p><p><a href=\"/\">{}</a></p>",
        esc(&t(locale, "demo.disabled")),
        esc(&t(locale, "demo.back")),
    );
    page(
        locale,
        StatusCode::FORBIDDEN,
        "demo.disabled.title",
        &Markup::default(),
        &body,
    )
}

fn banner(locale: Locale) -> Markup {
    html!(
        "<div role=\"note\" class=\"banner demo-banner\">{} <a href=\"{INSTALL_DOCS}\">{}</a></div>",
        esc(&t(locale, "demo.banner")),
        esc(&t(locale, "demo.banner.link")),
        INSTALL_DOCS = INSTALL_DOCS,
    )
}

/// Puts `banner` right after the opening `<body ...>` tag. Unchanged when there is none.
fn inject_banner(html: &str, banner: &str) -> String {
    let Some(start) = html.find("<body") else {
        return html.to_owned();
    };
    let Some(end) = html[start..].find('>') else {
        return html.to_owned();
    };
    let at = start + end + 1;
    format!("{}{banner}{}", &html[..at], &html[at..])
}

pub async fn gate_mw(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let peer: Option<IpAddr> = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let ip = pick_ip(req.headers(), peer, st.cfg.trust_proxy);
    if let Acquire::Blocked { .. } = st.limits.demo.try_acquire(&ip, Instant::now()) {
        let mut r = (StatusCode::TOO_MANY_REQUESTS, "too many requests").into_response();
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return r;
    }
    let (locale, _) = locale_of(req.headers(), req.uri().query(), None);
    if refuses(req.method(), req.uri().path()) {
        return refusal(locale, req.uri().path());
    }
    let resp = next.run(req).await;
    let is_html = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|c| c.starts_with("text/html"));
    if !is_html {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_PAGE).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let html = inject_banner(&String::from_utf8_lossy(&bytes), &banner(locale));
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(html))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_pass_and_every_other_method_is_refused() {
        assert!(!refuses(&Method::GET, "/apps"));
        assert!(!refuses(&Method::HEAD, "/apps"));
        assert!(!refuses(&Method::GET, "/search.json"));
        for m in [Method::PUT, Method::DELETE, Method::PATCH, Method::TRACE] {
            assert!(refuses(&m, "/apps/x"), "{m}");
        }
        assert!(refuses(&Method::POST, "/apps/x/deploy"));
        assert!(refuses(&Method::POST, "/api/v1/apps/x/deploy"));
        assert!(refuses(&Method::POST, "/hooks/git/x"));
    }

    #[test]
    fn only_sign_in_and_out_may_post() {
        for p in ALLOWED_POSTS {
            assert!(!refuses(&Method::POST, p), "{p}");
        }
        // Near misses stay refused.
        assert!(refuses(&Method::POST, "/login/"));
        assert!(refuses(&Method::POST, "/login/x"));
        assert!(refuses(&Method::POST, "/2fa/enrol"));
        assert!(refuses(&Method::POST, "/setup"));
        assert!(refuses(&Method::POST, "/settings/tokens"));
    }

    #[test]
    fn sockets_and_key_creation_are_refused_even_as_reads() {
        assert!(refuses(&Method::GET, "/apps/1/logs/ws"));
        assert!(refuses(&Method::GET, "/terminal/1/web/ws"));
        assert!(refuses(&Method::GET, "/servers/key"));
    }

    #[test]
    fn banner_goes_right_after_the_body_tag() {
        let h = inject_banner(
            "<html><body class=\"a\"><main>x</main></body></html>",
            "[B]",
        );
        assert_eq!(h, "<html><body class=\"a\">[B]<main>x</main></body></html>");
        assert_eq!(inject_banner("plain", "[B]"), "plain");
    }

    #[test]
    fn banner_links_to_the_install_docs_in_both_languages() {
        for l in [Locale::En, Locale::Ar] {
            let b = banner(l);
            assert!(b.contains(INSTALL_DOCS));
            assert!(!t(l, "demo.banner").is_empty());
            // Drawn by the stylesheet, so it follows the theme: no inline style, no colour.
            assert!(b.contains("class=\"banner demo-banner\""));
            assert!(!b.contains("style=") && !b.contains("color"));
        }
    }
}
