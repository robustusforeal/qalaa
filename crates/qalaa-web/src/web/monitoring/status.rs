//! The public status page. `/status` is the admin screen (session, Owner and Admin edit,
//! everyone with monitoring access reads). `/status/<slug>` is the page itself: no session,
//! no cookie, read only. It is outside the session middleware on purpose, so it does its own
//! rate limit and security headers, answers an unknown slug and a switched off page the same
//! way, and prints only what `PublicPage` holds, every value escaped.

use crate::html;
use crate::web::markup::Markup;
use std::net::SocketAddr;
use std::time::Instant;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Form, extract::ConnectInfo};
use qalaa_core::apps;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::ratelimit::Acquire;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::status::store::{self as status_store, Config};
use qalaa_core::status::{
    Incident, PublicMonitor, PublicPage, State as Health, format_utc, parse_name, parse_slug,
    parse_title,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, who};
use crate::web::ctx::{Ctx, pick_ip};
use crate::web::html::{alert, esc, field, form, page, redirect, submit};
use crate::web::state::AppState;

// ---- the public page --------------------------------------------------------

#[derive(Deserialize)]
pub struct LangQuery {
    lang: Option<String>,
}

fn plain(status: StatusCode, msg: &'static str) -> Response {
    let mut r = (status, msg).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}

fn state_key(s: Health) -> (&'static str, &'static str) {
    match s {
        Health::Up => ("up", "status.state.up"),
        Health::Down => ("down", "status.state.down"),
        Health::Unknown => ("unknown", "status.state.unknown"),
    }
}

fn incident_line(l: Locale, i: &Incident) -> Markup {
    let end = i
        .end
        .map_or_else(|| t(l, "status.incident.ongoing"), format_utc);
    html!(
        "<li><span dir=\"ltr\">{} - {}</span></li>",
        esc(&format_utc(i.start)),
        esc(&end)
    )
}

fn monitor_html(l: Locale, m: &PublicMonitor) -> Markup {
    let (class, key) = state_key(m.state);
    let uptime = m
        .uptime_pct
        .map_or_else(|| t(l, "status.uptime.none"), |p| format!("{p:.2}%"));
    let incidents = if m.incidents.is_empty() {
        html!(
            "<p><small>{}</small></p>",
            esc(&t(l, "status.incident.none"))
        )
    } else {
        let items: Markup = m
            .incidents
            .iter()
            .map(|i| incident_line(l, i))
            .collect::<Markup>();
        html!(
            "<p><small>{}</small></p><ul>{items}</ul>",
            esc(&t(l, "status.incident.recent")),
            items = items
        )
    };
    html!(
        "<section class=\"m\"><h2>{name}</h2><p class=\"s {class}\">{state}</p>\
         <p>{label} <span dir=\"ltr\">{uptime}</span></p>{incidents}</section>",
        name = esc(&m.name),
        state = esc(&t(l, key)),
        label = esc(&t(l, "status.uptime")),
        uptime = esc(&uptime),
        class = class,
        incidents = incidents,
    )
}

/// The whole public document. Pure, so a test can read it.
pub fn render_public(l: Locale, p: &PublicPage) -> Markup {
    let monitors: Markup = p
        .monitors
        .iter()
        .map(|m| monitor_html(l, m))
        .collect::<Markup>();
    html!(
        "<!DOCTYPE html><html lang=\"{lang}\" dir=\"{dir}\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">\
         <title>{title}</title><style>{css}</style></head><body><h1>{title}</h1>{monitors}\
         <p><small>{note}</small></p>{switch}</body></html>",
        css = Markup::trusted(crate::style::public_stylesheet(
            &crate::web::html::LOOK
                .try_with(Clone::clone)
                .unwrap_or_default()
        )),
        lang = l.code(),
        dir = l.dir(),
        title = esc(&p.title),
        note = esc(&t(l, "status.note")),
        switch = crate::web::lang_switch::links(l),
        monitors = monitors,
    )
}

/// The same page as data: title, the overall state and the name and state of each monitor.
/// Nothing the HTML page does not show (no uptime, incidents, ids or host names). Pure, so
/// a test can compare it with `render_public`.
pub fn render_json(p: &PublicPage) -> String {
    let word = |s: Health| state_key(s).0;
    let overall = if p.monitors.is_empty() {
        "unknown"
    } else if p.monitors.iter().any(|m| matches!(m.state, Health::Down)) {
        "down"
    } else if p
        .monitors
        .iter()
        .any(|m| matches!(m.state, Health::Unknown))
    {
        "unknown"
    } else {
        "up"
    };
    let monitors: Vec<serde_json::Value> = p
        .monitors
        .iter()
        .map(|m| serde_json::json!({ "name": m.name, "state": word(m.state) }))
        .collect();
    serde_json::json!({ "title": p.title, "state": overall, "monitors": monitors }).to_string()
}

fn security_headers(h: &mut HeaderMap, content_type: &'static str) {
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    // Shared caches may keep it for 30 seconds, so a flood costs one query per cache.
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=30"),
    );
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
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
}

/// `/status/<slug>` is the page and `/status/<slug>.json` is the same data as JSON. Both
/// come through this handler, so they share the limit, the 404 and the headers.
pub async fn public_get(
    State(st): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(raw): Path<String>,
    Query(q): Query<LangQuery>,
    headers: HeaderMap,
) -> Response {
    let ip = pick_ip(
        &headers,
        peer.map(|Extension(ConnectInfo(a))| a.ip()),
        st.cfg.trust_proxy,
    );
    if let Acquire::Blocked { .. } = st.limits.status.try_acquire(&ip, Instant::now()) {
        let mut r = plain(StatusCode::TOO_MANY_REQUESTS, "too many requests");
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return r;
    }
    let (slug, json) = match raw.strip_suffix(".json") {
        Some(s) => (s, true),
        None => (raw.as_str(), false),
    };
    let Ok(slug) = parse_slug(slug) else {
        return plain(StatusCode::NOT_FOUND, "not found");
    };
    let data = match status_store::public_page(&st.pool, &slug).await {
        Ok(Some(d)) => d,
        Ok(None) => return plain(StatusCode::NOT_FOUND, "not found"),
        Err(e) => {
            tracing::error!("status page failed: {e}");
            return plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let l = if q.lang.as_deref() == Some("en") {
        Locale::En
    } else {
        Locale::Ar
    };
    // No CORS header is set on either form.
    let (body, content_type) = if json {
        (render_json(&data), "application/json")
    } else {
        (render_public(l, &data).into(), "text/html; charset=utf-8")
    };
    let csp = crate::web::html::page_csp(&body, "", "'none'");
    let mut r = (StatusCode::OK, body).into_response();
    security_headers(r.headers_mut(), content_type);
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, csp);
    r
}

// ---- the admin screen -------------------------------------------------------

async fn admin_page(
    st: &AppState,
    cx: &Ctx,
    code: StatusCode,
    can_manage: bool,
    error: Option<&str>,
) -> Response {
    let l = cx.locale;
    let loaded = tokio::try_join!(
        async { status_store::get_config(&st.pool).await },
        async { status_store::list_selected(&st.pool).await },
        async { apps::list_apps(&st.pool).await },
    );
    let (cfg, chosen, all) = match loaded {
        Ok(v) => v,
        Err(e) => {
            return internal(l, format_args!("status admin page failed: {e}"));
        }
    };
    let cfg = cfg.unwrap_or(Config {
        enabled: false,
        slug: "status".into(),
        title: t(l, "status.default_title"),
    });
    let mut body = Markup::default();
    if let Some(key) = error {
        body.push(alert(l, key));
    }
    body.push(html!("<p>{}</p>", esc(&t(l, "status.intro"))));
    if cfg.enabled {
        body.push(html!(
            "<p>{} <a href=\"/status/{s}\" dir=\"ltr\">/status/{s}</a></p>",
            esc(&t(l, "status.link")),
            s = esc(&cfg.slug)
        ));
    }
    let dis = if can_manage { "" } else { " disabled" };
    let mut inner = html!(
        "<p><label><input type=\"checkbox\" name=\"enabled\" value=\"on\"{}{dis}> {}</label></p>{}{}",
        if cfg.enabled { " checked" } else { "" },
        esc(&t(l, "status.enabled")),
        field(
            l,
            "status.slug",
            "slug",
            "text",
            &cfg.slug,
            html!(
                "required maxlength=\"40\" dir=\"ltr\" spellcheck=\"false\"{dis}",
                dis = dis
            )
        ),
        field(
            l,
            "status.page_title",
            "title",
            "text",
            &cfg.title,
            html!("required maxlength=\"80\"{dis}", dis = dis)
        ),
        dis = dis,
    );
    inner.push(html!("<h2>{}</h2>", esc(&t(l, "status.monitors"))));
    for a in &all {
        let name = chosen.iter().find(|(id, _)| *id == a.id).map(|(_, n)| n);
        inner.push(html!(
            "<p><label><input type=\"checkbox\" name=\"app_{id}\" value=\"on\"{chk}{dis}> \
             <span dir=\"ltr\">{app}</span></label><br>{pub_name}</p>",
            id = a.id,
            chk = if name.is_some() { " checked" } else { "" },
            app = esc(&a.name),
            pub_name = field(
                l,
                "status.public_name",
                &format!("name_{}", a.id),
                "text",
                name.map_or(a.name.as_str(), String::as_str),
                html!("maxlength=\"60\"{dis}", dis = dis)
            ),
            dis = dis,
        ));
    }
    if can_manage {
        inner.push(submit(l, "status.save"));
        body.push(form("/status", &cx.csrf, &inner));
    } else {
        body.push(&inner);
    }
    page(l, code, "status.title", &nav(cx), &body)
}

pub async fn admin_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewMonitoring, "status-page").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let can = policy::allowed(a.info.role, Action::ManageMonitoring);
    admin_page(&st, &cx, StatusCode::OK, can, None).await
}

type Validated = (Config, Vec<(Uuid, String)>);

/// The form into stored values. The error is the i18n key to show.
fn validate(
    fields: &[(String, String)],
    known: &[(Uuid, String)],
) -> Result<Validated, &'static str> {
    let get = |k: &str| {
        fields
            .iter()
            .find(|(n, _)| n == k)
            .map_or("", |(_, v)| v.as_str())
    };
    let cfg = Config {
        enabled: !get("enabled").is_empty(),
        slug: parse_slug(get("slug").trim())?,
        title: parse_title(get("title"))?,
    };
    let mut chosen = Vec::new();
    // Only apps that exist are looked at, in the order of the list, so a forged field
    // name cannot add anything else.
    for (id, app_name) in known {
        if get(&format!("app_{id}")).is_empty() {
            continue;
        }
        let typed = get(&format!("name_{id}"));
        chosen.push((
            *id,
            parse_name(if typed.trim().is_empty() {
                app_name
            } else {
                typed
            })?,
        ));
    }
    Ok((cfg, chosen))
}

pub async fn admin_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageMonitoring, "status-page").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let known: Vec<(Uuid, String)> = match apps::list_apps(&st.pool).await {
        Ok(v) => v.into_iter().map(|a| (a.id, a.name)).collect(),
        Err(e) => {
            return internal(cx.locale, format_args!("status save: apps not read: {e}"));
        }
    };
    let (cfg, chosen) = match validate(&fields, &known) {
        Ok(v) => v,
        Err(key) => {
            return admin_page(&st, &cx, StatusCode::UNPROCESSABLE_ENTITY, true, Some(key)).await;
        }
    };
    if let Err(e) = status_store::save(&st.pool, &cfg, &chosen).await {
        return internal(cx.locale, format_args!("status page not saved: {e}"));
    }
    audit(
        &st,
        who(a),
        actions::STATUS_PAGE_SET,
        "status-page",
        Outcome::Success,
        serde_json::json!({
            "enabled": cfg.enabled,
            "slug": cfg.slug,
            "apps": chosen.iter().map(|(id, _)| id.to_string()).collect::<Vec<_>>(),
        }),
    )
    .await;
    redirect("/status")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page_with(name: &str) -> PublicPage {
        PublicPage {
            title: "<b>T</b>".into(),
            monitors: vec![PublicMonitor {
                name: name.into(),
                state: Health::Down,
                uptime_pct: Some(99.5),
                incidents: vec![Incident {
                    start: 0,
                    end: None,
                }],
            }],
        }
    }

    #[test]
    fn everything_a_visitor_sees_is_escaped() {
        let html = render_public(Locale::En, &page_with("<script>alert(1)</script>"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<b>T</b>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("99.50%"));
        assert!(html.contains("1970-01-01 00:00 UTC"));
    }

    #[test]
    fn the_json_says_what_the_html_says_and_nothing_more() {
        let mut p = page_with("Website");
        p.monitors.push(PublicMonitor {
            name: "API".into(),
            state: Health::Up,
            uptime_pct: Some(100.0),
            incidents: vec![],
        });
        let html = render_public(Locale::En, &p);
        let v: serde_json::Value = serde_json::from_str(&render_json(&p)).unwrap();
        assert_eq!(v["title"], p.title);
        assert_eq!(v["state"], "down");
        let list = v["monitors"].as_array().unwrap();
        assert_eq!(list.len(), p.monitors.len());
        for (j, m) in list.iter().zip(&p.monitors) {
            // Every name is on the page, and the state word is the one the page's class
            // and text come from.
            assert!(html.contains(&*esc(j["name"].as_str().unwrap())));
            let (class, key) = state_key(m.state);
            assert_eq!(j["state"], class);
            assert!(html.contains(&*esc(&t(Locale::En, key))));
            // Only these two fields per monitor.
            assert_eq!(j.as_object().unwrap().len(), 2);
        }
        assert_eq!(v.as_object().unwrap().len(), 3);
        let text = render_json(&p);
        assert!(!text.contains("uptime") && !text.contains("incident"));
    }

    #[test]
    fn the_overall_state_is_the_worst_one() {
        let mut p = page_with("a");
        let state = |p: &PublicPage| {
            serde_json::from_str::<serde_json::Value>(&render_json(p)).unwrap()["state"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        p.monitors[0].state = Health::Up;
        assert_eq!(state(&p), "up");
        p.monitors[0].state = Health::Unknown;
        assert_eq!(state(&p), "unknown");
        p.monitors[0].state = Health::Down;
        assert_eq!(state(&p), "down");
        p.monitors.clear();
        assert_eq!(state(&p), "unknown");
    }

    #[test]
    fn the_public_page_uses_the_panel_tokens_and_has_a_dark_set() {
        for l in [Locale::En, Locale::Ar] {
            let html = render_public(l, &page_with("x"));
            for part in [
                "--accent:",
                "--fs-base:",
                "--sp-4:",
                "@media (prefers-color-scheme:dark)",
                "var(--font)",
                "html[lang=ar]",
                "color:var(--ok)",
                "color:var(--danger)",
            ] {
                assert!(html.contains(part), "{part}");
            }
            assert!(!html.contains("#8886") && !html.contains("#b3261e"));
        }
    }

    #[test]
    fn the_page_has_no_form_link_or_script() {
        let html = render_public(Locale::Ar, &page_with("x"));
        assert!(!html.contains("<form") && !html.contains("<script") && !html.contains("/login"));
        assert!(html.contains("dir=\"rtl\""));
    }

    #[test]
    fn only_known_apps_can_be_chosen_and_names_are_checked() {
        let a = Uuid::from_u128(1);
        let b = Uuid::from_u128(2);
        let known = vec![(a, "web".to_owned()), (b, "db".to_owned())];
        let f = |extra: &[(&str, &str)]| {
            let mut v: Vec<(String, String)> = vec![
                ("slug".into(), "status".into()),
                ("title".into(), "Acme".into()),
            ];
            v.extend(
                extra
                    .iter()
                    .map(|(k, x)| ((*k).to_owned(), (*x).to_owned())),
            );
            v
        };
        let ghost = Uuid::from_u128(9);
        let (_, chosen) = validate(
            &f(&[
                (&format!("app_{a}"), "on"),
                (&format!("name_{a}"), "Website"),
                (&format!("app_{ghost}"), "on"),
            ]),
            &known,
        )
        .unwrap();
        assert_eq!(chosen, vec![(a, "Website".to_owned())]);
        // An empty public name falls back to the app name, a bad one is refused.
        let (_, chosen) = validate(&f(&[(&format!("app_{b}"), "on")]), &known).unwrap();
        assert_eq!(chosen, vec![(b, "db".to_owned())]);
        let bad = f(&[(&format!("app_{a}"), "on"), (&format!("name_{a}"), "x\ny")]);
        assert_eq!(validate(&bad, &known).unwrap_err(), "status.error.name");
        assert!(parse_slug("BAD").is_err());
    }
}
