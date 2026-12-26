//! Per-request context: locale, session, client IP and CSRF. One middleware does all
//! of it so no route can forget the CSRF check.

use crate::html;
use crate::web::markup::Markup;
use std::net::{IpAddr, SocketAddr};

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::token::{ct_eq, hash_token, new_token};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store::{self, SessionInfo};
use tracing::Instrument;

use crate::web::actions;
use crate::web::common::{REFERENCE, audit, new_reference, parent_page, who};
use crate::web::html::{BACK, esc, page, redirect};
use crate::web::state::AppState;

// With Secure cookies the names carry `__Host-`: a browser then accepts them only from this
// exact host, so an app on a sibling subdomain cannot plant one. Plain names on loopback HTTP.
pub fn session_cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-qalaa_session"
    } else {
        "qalaa_session"
    }
}

pub fn csrf_cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-qalaa_csrf"
    } else {
        "qalaa_csrf"
    }
}

const LANG_COOKIE: &str = "qalaa_lang";
/// The page a visitor asked for before signing in. The first visit to `/` after sign-in,
/// whichever way they signed in, goes there.
const NEXT_COOKIE: &str = "qalaa_next";
const MAX_FORM_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct Authed {
    pub info: SessionInfo,
    pub id_hash: [u8; 32],
}

#[derive(Clone)]
pub struct Ctx {
    pub locale: Locale,
    pub session: Option<Authed>,
    /// Token to embed in forms: session-bound when logged in, double-submit otherwise.
    pub csrf: String,
    pub ip: String,
    /// What the sidebar needs besides the role: the page being shown and the setup steps left.
    pub side: Side,
}

#[derive(Clone, Default)]
pub struct Side {
    /// The `User-Agent` of the request, cut to what a session row may hold.
    pub agent: String,
    /// The GET page this answer belongs to: the request path, or for a post the page its form
    /// is on. The language switcher and the sidebar use it.
    pub path: String,
    /// The path a post was sent to; the confirm step sends it there again.
    pub action: String,
    /// The query pairs of the request without `lang`, so the language form can keep them.
    pub query: Vec<(String, String)>,
    pub setup_left: usize,
    /// The posted form carried `confirm=yes`: a destructive action may run.
    pub confirmed: bool,
}

/// `Set-Cookie` value. Always HttpOnly and SameSite=Strict.
pub fn cookie(name: &str, value: &str, secure: bool, max_age_secs: u64) -> String {
    let mut c =
        format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}");
    if secure {
        c.push_str("; Secure");
    }
    c
}

pub fn expired_cookie(name: &str, secure: bool) -> String {
    cookie(name, "", secure, 0)
}

pub fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
}

/// The client address: behind a trusted proxy, the right-most `X-Forwarded-For` entry over
/// all header lines (a proxy may append its own line), otherwise the TCP peer.
pub fn pick_ip(headers: &HeaderMap, peer: Option<IpAddr>, trust_proxy: bool) -> String {
    if trust_proxy
        && let Some(last) = headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .map(str::trim)
        && let Ok(ip) = last.parse::<IpAddr>()
    {
        return ip.to_string();
    }
    peer.map_or_else(|| "unknown".to_owned(), |p| p.to_string())
}

/// Same-origin check for state-changing requests (defense in depth next to the token).
pub fn origin_ok(headers: &HeaderMap) -> bool {
    if headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) == Some("cross-site") {
        return false;
    }
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    // A browser hiding its origin (privacy-sensitive context) still proves same-origin here.
    if origin == "null" {
        return headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) == Some("same-origin");
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    origin
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(""))
        .is_some_and(|h| !h.is_empty() && h.eq_ignore_ascii_case(host))
}

/// The language of a request and whether it came from `?lang=`: a known `?lang=` first (an
/// unknown one is ignored), then the signed-in user's saved preference, then the cookie, then
/// `Accept-Language`, then Arabic.
pub(super) fn locale_of(
    headers: &HeaderMap,
    query: Option<&str>,
    saved: Option<Locale>,
) -> (Locale, bool) {
    let from_query = query
        .into_iter()
        .flat_map(|q| q.split('&'))
        .filter_map(|kv| kv.strip_prefix("lang="))
        .find_map(Locale::from_code);
    if let Some(l) = from_query {
        return (l, true);
    }
    let l = saved
        .or_else(|| read_cookie(headers, LANG_COOKIE).and_then(Locale::from_code))
        .or_else(|| {
            headers
                .get(header::ACCEPT_LANGUAGE)
                .and_then(|v| v.to_str().ok())
                .and_then(Locale::from_accept_language)
        })
        .unwrap_or(Locale::Ar);
    (l, false)
}

/// The saved language of a fully signed-in user. None for no session, an unfinished sign-in,
/// the shared demo account, a user with nothing saved, or a read that failed (logged).
async fn saved_language(st: &AppState, session: Option<&Authed>) -> Option<Locale> {
    let a = session.filter(|a| a.info.stage == store::Stage::Full && !st.cfg.demo)?;
    match store::user_language(&st.pool, a.info.user_id).await {
        Ok(code) => code.as_deref().and_then(Locale::from_code),
        Err(e) => {
            tracing::error!("saved language not read: {e}");
            None
        }
    }
}

/// Keeps the stored preference in step with what the request settled on: a language chosen
/// with `?lang=` replaces it, and a user with none yet gets the negotiated one. A failed write
/// is logged and the page is served anyway.
async fn keep_language(
    st: &AppState,
    session: Option<&Authed>,
    saved: Option<Locale>,
    locale: Locale,
    from_query: bool,
) {
    let Some(a) = session.filter(|a| a.info.stage == store::Stage::Full && !st.cfg.demo) else {
        return;
    };
    let done = if from_query && saved != Some(locale) {
        let done = store::set_user_language(&st.pool, a.info.user_id, locale.code()).await;
        if matches!(done, Ok(true)) {
            audit(
                st,
                who(a),
                actions::LANGUAGE_SET,
                &format!("user:{}", a.info.user_id),
                Outcome::Success,
                serde_json::json!({ "language": locale.code() }),
            )
            .await;
        }
        done
    } else if saved.is_none() {
        store::set_user_language_if_unset(&st.pool, a.info.user_id, locale.code()).await
    } else {
        return;
    };
    if let Err(e) = done {
        tracing::error!("language not saved: {e}");
    }
}

/// The query of the request as pairs, without `lang`.
fn query_without_lang(query: Option<&str>) -> Vec<(String, String)> {
    query
        .and_then(|q| serde_urlencoded::from_str::<Vec<(String, String)>>(q).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|(k, _)| k != "lang")
        .collect()
}
fn submitted_token(headers: &HeaderMap, body: &[u8]) -> Option<String> {
    if let Some(h) = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) {
        return Some(h.to_owned());
    }
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"));
    if !is_form {
        return None;
    }
    serde_urlencoded::from_bytes::<Vec<(String, String)>>(body)
        .ok()?
        .into_iter()
        .find(|(k, _)| k == "csrf")
        .map(|(_, v)| v)
}

fn is_confirmed(body: &[u8]) -> bool {
    serde_urlencoded::from_bytes::<Vec<(String, String)>>(body)
        .is_ok_and(|pairs| pairs.iter().any(|(k, v)| k == "confirm" && v == "yes"))
}

/// A request the middleware itself refuses, as a page in the visitor's language: the reason
/// under `key` and one link onward.
fn refusal(locale: Locale, status: StatusCode, key: &str, href: &str, link: &str) -> Response {
    let body = html!(
        "<p role=\"alert\" class=\"err\">{}</p><p><a href=\"{}\">{}</a></p>",
        esc(&t(locale, key)),
        esc(href),
        esc(&t(locale, link)),
    );
    let mut r = page(locale, status, "error.title", &Markup::default(), &body);
    harden(&mut r);
    r
}

/// The path of the page the form was on, from `Referer`, and only when it is this panel's.
fn came_from(headers: &HeaderMap) -> &str {
    let text = |h: header::HeaderName| headers.get(h).and_then(|v| v.to_str().ok());
    let host = text(header::HOST).unwrap_or_default();
    text(header::REFERER)
        .and_then(|r| r.split_once("://"))
        .and_then(|(_, rest)| rest.split_at_checked(rest.find('/')?))
        .filter(|(h, path)| h.eq_ignore_ascii_case(host) && !path.starts_with("//"))
        .map_or("/", |(_, path)| path)
}

/// Why a post without a usable token is refused. With no session on a path that needs one,
/// the session ended while the form was open.
fn refused_post(locale: Locale, headers: &HeaderMap, path: &str, signed_in: bool) -> Response {
    let open = matches!(path, "/login" | "/setup" | "/recover" | "/reset-password")
        || path.starts_with("/invite");
    if signed_in || open {
        let back = came_from(headers);
        refusal(
            locale,
            StatusCode::FORBIDDEN,
            "error.form_refused",
            back,
            "error.back",
        )
    } else {
        refusal(
            locale,
            StatusCode::FORBIDDEN,
            "error.session_ended",
            "/login",
            "error.sign_in",
        )
    }
}

fn add_cookie(resp: &mut Response, c: &str) {
    if let Ok(v) = HeaderValue::from_str(c) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}

fn harden(resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    h.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        header::REFERRER_POLICY,
        // not no-referrer: Chromium then sends `Origin: null` on same-origin form POSTs.
        HeaderValue::from_static("same-origin"),
    );
    // Browsers ignore this over plain HTTP. No includeSubDomains (app subdomains are separate
    // sites), no preload.
    h.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
    // A page may bring a policy of its own (the terminal needs one script). Otherwise
    // no script and no connection is allowed at all.
    if !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'none'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
        );
    }
}

/// A path on this panel and nothing else: no other site, nothing a cookie or header could
/// read differently.
fn safe_next(v: &str) -> bool {
    v.len() <= 512
        && v.starts_with('/')
        && !v.starts_with("//")
        && v.bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b';' | b',' | b'"'))
}

/// Wire bytes a pasted `.env` may take: every decoded byte can become `%XX`, plus the
/// field names and the CSRF token. The decoded cap stays `app_env::MAX_PASTE_BYTES`.
const PASTE_FORM_BYTES: usize = qalaa_core::apps::env::MAX_PASTE_BYTES * 3 + 4096;

/// Wire bytes a workspace file may take on its two routes: every byte can become `%XX`, plus
/// the CSRF token and the plan fingerprint of the apply step.
pub(super) const WORKSPACE_FORM_BYTES: usize = qalaa_core::workspace::MAX_BYTES * 3 + 4096;

/// The body limit of a form post: the usual one, and a larger one for the two paste routes and
/// the two workspace routes.
fn form_limit(path: &str) -> usize {
    if matches!(path, "/workspace/plan" | "/workspace/apply") {
        return WORKSPACE_FORM_BYTES;
    }
    let paste = path
        .strip_prefix("/apps/")
        .is_some_and(|r| r.ends_with("/secrets/paste") || r.ends_with("/secrets/paste/confirm"));
    if paste {
        PASTE_FORM_BYTES
    } else {
        MAX_FORM_BYTES
    }
}

/// The signed-in session named by the request's cookie, if it is still good.
async fn session_of(
    st: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<Option<Authed>, Response> {
    Ok(
        match read_cookie(headers, session_cookie_name(st.cfg.cookie_secure)) {
            Some(raw) => {
                let id_hash = hash_token(raw);
                match store::touch_session(
                    &st.pool,
                    &id_hash,
                    st.cfg.idle_timeout.as_secs_f64(),
                    st.cfg.absolute_timeout.as_secs_f64(),
                )
                .await
                {
                    Ok(info) => info.map(|info| Authed { info, id_hash }),
                    Err(e) => {
                        tracing::error!("session lookup failed: {e}");
                        let locale = locale_of(headers, uri.query(), None).0;
                        let status = StatusCode::INTERNAL_SERVER_ERROR;
                        return Err(refusal(locale, status, "error.internal", "/", "error.back"));
                    }
                }
            }
            None => None,
        },
    )
}

/// The request's CSRF token, and whether it is new and has to be sent as a cookie.
fn csrf_of(
    st: &AppState,
    headers: &HeaderMap,
    session: Option<&Authed>,
) -> Result<(String, bool), ()> {
    let sent = read_cookie(headers, csrf_cookie_name(st.cfg.cookie_secure));
    match (session, sent) {
        (Some(s), _) => Ok((s.info.csrf_token.clone(), false)),
        (None, Some(c)) => Ok((c.to_owned(), false)),
        (None, None) => new_token().map(|t| (t, true)).map_err(|_| ()),
    }
}

/// Refuses a form from another origin, over the size limit or without the CSRF token.
/// Gives back the request with its body, and whether the form was confirmed.
async fn check_post(
    req: Request,
    locale: Locale,
    (csrf, new_csrf_cookie): (&str, bool),
    signed_in: bool,
) -> Result<(Request, bool), Response> {
    if !origin_ok(req.headers()) {
        let path = req.uri().path();
        return Err(refused_post(locale, req.headers(), path, signed_in));
    }
    let (parts, body) = req.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, form_limit(parts.uri.path())).await else {
        let back = came_from(&parts.headers);
        let status = StatusCode::PAYLOAD_TOO_LARGE;
        return Err(refusal(
            locale,
            status,
            "error.too_large",
            back,
            "error.back",
        ));
    };
    let ok = submitted_token(&parts.headers, &bytes).is_some_and(|s| ct_eq(&s, csrf));
    if !ok || new_csrf_cookie {
        return Err(refused_post(
            locale,
            &parts.headers,
            parts.uri.path(),
            signed_in,
        ));
    }
    let confirmed = is_confirmed(&bytes);
    Ok((Request::from_parts(parts, Body::from(bytes)), confirmed))
}

/// What a page needs to know about the request besides who sent it.
async fn side_of(
    st: &AppState,
    (headers, uri): (&HeaderMap, &Uri),
    session: Option<&Authed>,
    posted: bool,
    confirmed: bool,
) -> Side {
    Side {
        confirmed,
        agent: headers
            .get(axum::http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.chars().take(200).collect())
            .unwrap_or_default(),
        path: if posted {
            parent_page(uri.path())
        } else {
            uri.path().to_owned()
        },
        query: if posted {
            Vec::new()
        } else {
            query_without_lang(uri.query())
        },
        action: uri.path().to_owned(),
        setup_left: match session {
            Some(a) if a.info.stage == store::Stage::Full => {
                crate::web::home::home_page::setup_left(&st.pool)
                    .await
                    .unwrap_or_else(|e| {
                        tracing::error!("setup steps count failed: {e}");
                        0
                    })
            }
            _ => 0,
        },
    }
}

pub async fn ctx_mw(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let ip = pick_ip(req.headers(), peer, st.cfg.trust_proxy);

    let session = match session_of(&st, req.headers(), req.uri()).await {
        Ok(session) => session,
        Err(refused) => return refused,
    };

    let full = session
        .as_ref()
        .is_some_and(|a| a.info.stage == store::Stage::Full);
    if full
        && *req.method() == Method::GET
        && req.uri().path() == "/"
        && let Some(to) = read_cookie(req.headers(), NEXT_COOKIE).filter(|n| safe_next(n))
    {
        let mut resp = redirect(to);
        add_cookie(
            &mut resp,
            &expired_cookie(NEXT_COOKIE, st.cfg.cookie_secure),
        );
        harden(&mut resp);
        return resp;
    }
    // Only a page a browser asked for, never a script's request.
    let wanted = (*req.method() == Method::GET
        && req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/html")))
    .then(|| req.uri().path_and_query())
    .flatten()
    .map(|p| p.as_str().to_owned())
    .filter(|p| p != "/" && safe_next(p));

    let saved = saved_language(&st, session.as_ref()).await;
    let (locale, lang_from_query) = locale_of(req.headers(), req.uri().query(), saved);
    keep_language(&st, session.as_ref(), saved, locale, lang_from_query).await;

    let Ok((csrf, new_csrf_cookie)) = csrf_of(&st, req.headers(), session.as_ref()) else {
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        return refusal(locale, status, "error.internal", "/", "error.back");
    };

    let posted = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let mut confirmed = false;
    if posted {
        let token = (csrf.as_str(), new_csrf_cookie);
        (req, confirmed) = match check_post(req, locale, token, session.is_some()).await {
            Ok(checked) => checked,
            Err(refused) => return refused,
        };
    }

    let side = side_of(
        &st,
        (req.headers(), req.uri()),
        session.as_ref(),
        posted,
        confirmed,
    )
    .await;
    // For layers inside the router that have no state of their own (the per-app gate).
    req.extensions_mut().insert(st.clone());
    req.extensions_mut().insert(Ctx {
        locale,
        session,
        csrf: csrf.clone(),
        ip,
        side,
    });
    let reference = new_reference();
    let span = tracing::error_span!("request", reference);
    let back = posted.then(|| parent_page(req.uri().path()));
    let answer = REFERENCE.scope(reference, next.run(req).instrument(span));
    let mut resp = match back {
        Some(back) => BACK.scope(back, answer).await,
        None => answer.await,
    };
    if let Some(wanted) = wanted
        && resp.status() == StatusCode::SEE_OTHER
        && resp
            .headers()
            .get(header::LOCATION)
            .is_some_and(|l| l == "/login")
    {
        let next = cookie(NEXT_COOKIE, &wanted, st.cfg.cookie_secure, 600);
        add_cookie(&mut resp, &next);
    }
    if new_csrf_cookie {
        let secure = st.cfg.cookie_secure;
        let token = cookie(csrf_cookie_name(secure), &csrf, secure, 24 * 3600);
        add_cookie(&mut resp, &token);
    }
    if lang_from_query {
        let secure = st.cfg.cookie_secure;
        let lang = cookie(LANG_COOKIE, locale.code(), secure, 365 * 24 * 3600);
        add_cookie(&mut resp, &lang);
    }
    harden(&mut resp);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    #[test]
    fn a_page_keeps_its_own_policy_and_every_other_gets_the_strict_default() {
        let mut plain = "x".into_response();
        harden(&mut plain);
        let csp = plain.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(csp.starts_with("default-src 'none'") && !csp.contains("script-src"));

        let mut own = "x".into_response();
        own.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; script-src 'self'"),
        );
        harden(&mut own);
        assert_eq!(
            own.headers()[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; script-src 'self'"
        );
        assert_eq!(own.headers()[header::X_FRAME_OPTIONS], "DENY");
        for r in [&plain, &own] {
            assert_eq!(
                r.headers()["permissions-policy"],
                "camera=(), microphone=(), geolocation=(), payment=()"
            );
            assert_eq!(r.headers()["cross-origin-opener-policy"], "same-origin");
        }
    }

    #[test]
    fn only_a_local_path_is_kept_for_after_sign_in() {
        for ok in ["/apps/1", "/approvals?x=1&y=%20", "/"] {
            assert!(safe_next(ok), "{ok}");
        }
        for bad in [
            "",
            "https://evil.example",
            "//evil.example",
            "/\\evil.example",
            "/a;b",
            "/a b",
            "/a\r\nSet-Cookie: x=1",
            "apps",
        ] {
            assert!(!safe_next(bad), "{bad:?}");
        }
    }

    #[test]
    fn cookie_has_httponly_samesite_strict_and_secure() {
        let c = cookie("qalaa_session", "abc", true, 60);
        assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict") && c.contains("Secure"));
        assert!(c.contains("Path=/"));
        assert!(!cookie("x", "y", false, 60).contains("Secure"));
    }

    #[test]
    fn reads_named_cookie_among_several() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; qalaa_session=tok; b=2"),
        );
        assert_eq!(read_cookie(&h, "qalaa_session"), Some("tok"));
        assert_eq!(read_cookie(&h, "missing"), None);
    }

    #[test]
    fn client_ip_uses_rightmost_forwarded_entry_only_when_trusted() {
        let peer: Option<IpAddr> = "10.0.0.1".parse().ok();
        let xff = |lines: &[&'static str]| {
            let mut h = HeaderMap::new();
            for l in lines {
                h.append("x-forwarded-for", HeaderValue::from_static(l));
            }
            h
        };
        let chain = xff(&["6.6.6.6, 1.2.3.4"]);
        assert_eq!(pick_ip(&chain, peer, true), "1.2.3.4");
        assert_eq!(pick_ip(&chain, peer, false), "10.0.0.1");
        // A proxy that adds its own line: the client's forged first line does not count.
        assert_eq!(
            pick_ip(&xff(&["6.6.6.6", "1.2.3.4"]), peer, true),
            "1.2.3.4"
        );
        assert_eq!(pick_ip(&xff(&["garbage"]), peer, true), "10.0.0.1");
        assert_eq!(pick_ip(&xff(&[]), None, false), "unknown");
    }

    #[test]
    fn cross_origin_is_rejected() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("panel.example:443"));
        assert!(origin_ok(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://panel.example:443"),
        );
        assert!(origin_ok(&h));
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(!origin_ok(&h));
        h.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!origin_ok(&h));
    }

    #[test]
    fn null_origin_needs_same_origin_fetch_metadata() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("panel.example:443"));
        h.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!origin_ok(&h));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(origin_ok(&h));
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!origin_ok(&h));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-site"));
        assert!(!origin_ok(&h));
    }

    #[test]
    fn the_language_order_is_query_then_saved_then_cookie_then_header_then_arabic() {
        let mut h = HeaderMap::new();
        assert_eq!(locale_of(&h, None, None), (Locale::Ar, false));
        h.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("en"));
        assert_eq!(locale_of(&h, None, None), (Locale::En, false));
        h.insert(header::COOKIE, HeaderValue::from_static("qalaa_lang=ar"));
        assert_eq!(locale_of(&h, None, None), (Locale::Ar, false));
        // The saved preference beats the cookie and the header.
        assert_eq!(locale_of(&h, None, Some(Locale::En)), (Locale::En, false));
        // `?lang=` beats everything, and an unknown one is ignored.
        assert_eq!(
            locale_of(&h, Some("lang=en"), Some(Locale::Ar)),
            (Locale::En, true)
        );
        assert_eq!(
            locale_of(&h, Some("lang=zz"), Some(Locale::En)),
            (Locale::En, false)
        );
    }

    #[test]
    fn token_is_read_from_form_or_header() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        assert_eq!(submitted_token(&h, b"a=1&csrf=tok%2B"), Some("tok+".into()));
        assert_eq!(submitted_token(&h, b"a=1"), None);
    }
}
