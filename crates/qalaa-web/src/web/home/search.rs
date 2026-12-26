//! Quick search: a results page that works without JavaScript, a small JSON list for the
//! search box script, and the script itself. Both answers come from one function, `run`,
//! so they can never disagree about what a role may see. Pages are the sidebar's own list;
//! servers, apps and domains are filtered in SQL with a hard limit.

use crate::html;
use crate::web::markup::Markup;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::auth::ratelimit::Acquire;
use qalaa_core::auth::scope::{PathVerdict, check_path};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::role::Role;
use qalaa_core::search::{self, Hits};
use serde::Deserialize;
use std::time::Instant;

use crate::web::common::{internal, nav, need_full};
use crate::web::ctx::Ctx;
use crate::web::html::{esc, page};
use crate::web::sidebar;
use crate::web::state::AppState;

const SEARCH_JS: &str = include_str!("../../../assets/search.js");

/// How many matched apps get quick actions.
const ACTION_APPS: usize = 3;

#[derive(Deserialize)]
pub struct Params {
    q: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Item {
    /// Catalog key of the group heading.
    pub group: &'static str,
    pub label: String,
    pub detail: String,
    pub href: String,
}

fn item(group: &'static str, label: String, detail: String, href: String) -> Item {
    Item {
        group,
        label,
        detail,
        href,
    }
}

/// Turns the pages and the database hits into the grouped list. Every group is checked
/// against the role here too, so a caller that fetched too much still shows nothing extra.
pub fn build(locale: Locale, role: Role, q: &str, hits: &Hits) -> Vec<Item> {
    let mut out: Vec<Item> = sidebar::page_hits(locale, role, q)
        .into_iter()
        .map(|(href, label)| item("search.group.pages", label, String::new(), href.to_owned()))
        .collect();
    if policy::allowed(role, Action::ViewServers) {
        out.extend(hits.servers.iter().map(|s| {
            item(
                "search.group.servers",
                s.name.clone(),
                s.host.clone(),
                format!("/servers/{}/containers", s.id),
            )
        }));
    }
    if policy::allowed(role, Action::ViewApps) {
        out.extend(hits.apps.iter().map(|a| {
            item(
                "search.group.apps",
                a.name.clone(),
                String::new(),
                format!("/apps/{}", a.id),
            )
        }));
        out.extend(hits.domains.iter().map(|d| {
            item(
                "search.group.domains",
                d.hostname.clone(),
                d.app_name.clone(),
                format!("/apps/{}", d.app_id),
            )
        }));
        for a in hits.apps.iter().take(ACTION_APPS) {
            if policy::allowed(role, Action::ManageApps) {
                out.push(item(
                    "search.group.actions",
                    format!("{} {}", t(locale, "search.act.deploy"), a.name),
                    String::new(),
                    format!("/apps/{}", a.id),
                ));
            }
            if policy::allowed(role, Action::ViewLogs) {
                out.push(item(
                    "search.group.actions",
                    format!("{} {}", t(locale, "search.act.logs"), a.name),
                    String::new(),
                    format!("/apps/{}/logs", a.id),
                ));
            }
        }
    }
    out
}

enum Fail {
    Anon,
    Limited,
    Db,
}

async fn run(st: &AppState, cx: &Ctx, raw: Option<&str>) -> Result<(String, Vec<Item>), Fail> {
    let a = need_full(cx).map_err(|_| Fail::Anon)?;
    let key = a.info.user_id.to_string();
    if let Acquire::Blocked { .. } = st.limits.search.try_acquire(&key, Instant::now()) {
        return Err(Fail::Limited);
    }
    let Some(q) = raw.and_then(search::normalize) else {
        return Ok((String::new(), Vec::new()));
    };
    let role = a.info.role;
    let mut hits = Hits::default();
    let db = |e: sqlx::Error| {
        tracing::error!("search failed: {e}");
        Fail::Db
    };
    // A limited user gets no server rows (their pages are closed to him) and only chosen apps,
    // filtered in SQL so the limit on rows does not hide an allowed app behind others.
    let only = a.info.scope.ids();
    if policy::allowed(role, Action::ViewServers) && only.is_none() {
        hits.servers = search::servers(&st.pool, &q).await.map_err(db)?;
    }
    if policy::allowed(role, Action::ViewApps) {
        hits.apps = search::apps(&st.pool, &q, only).await.map_err(db)?;
        hits.domains = search::domains(&st.pool, &q, only).await.map_err(db)?;
    }
    let mut items = build(cx.locale, role, &q, &hits);
    // The same gate as the router: a link a limited user could not open is not offered.
    items.retain(|i| check_path(&a.info.scope, &i.href) == PathVerdict::Allow);
    Ok((q, items))
}

fn limited() -> Response {
    let mut r = StatusCode::TOO_MANY_REQUESTS.into_response();
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    r
}

/// `text` escaped, with the first match of `q` (ASCII case ignored) in `<mark>`. Lower-casing
/// ASCII keeps every byte position, so the cut points are real character boundaries.
fn marked(text: &str, q: &str) -> Markup {
    let at = if q.is_empty() {
        None
    } else {
        text.to_ascii_lowercase().find(&q.to_ascii_lowercase())
    };
    match at {
        Some(i) => html!(
            "{}<mark>{}</mark>{}",
            esc(&text[..i]),
            esc(&text[i..i + q.len()]),
            esc(&text[i + q.len()..])
        ),
        None => esc(text),
    }
}

fn results_html(l: Locale, q: &str, items: &[Item]) -> Markup {
    let mut body = html!(
        "<form method=\"get\" action=\"/search\" role=\"search\"><p><label>{label}<br>\
         <input type=\"search\" name=\"q\" value=\"{q}\" maxlength=\"{max}\" autofocus></label> \
         <button type=\"submit\">{go}</button></p></form>",
        label = esc(&t(l, "search.label")),
        q = esc(q),
        max = search::MAX_QUERY,
        go = esc(&t(l, "search.submit")),
    );
    if q.is_empty() {
        return body;
    }
    if items.is_empty() {
        body.push(html!("<p>{}</p>", esc(&t(l, "search.empty"))));
        return body;
    }
    let mut last = "";
    for it in items {
        if it.group != last {
            if !last.is_empty() {
                body.push("</ul>");
            }
            body.push(html!("<h2>{}</h2><ul>", esc(&t(l, it.group))));
            last = it.group;
        }
        let detail = if it.detail.is_empty() {
            Markup::default()
        } else {
            html!("<span class=\"muted qd\">{}</span>", esc(&it.detail))
        };
        body.push(html!(
            "<li><a href=\"{}\"><span class=\"qn\">{}</span></a>{detail}</li>",
            esc(&it.href),
            marked(&it.label, q),
            detail = detail
        ));
    }
    body.push("</ul>");
    body
}

pub async fn page_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(p): Query<Params>,
) -> Response {
    let l = cx.locale;
    match run(&st, &cx, p.q.as_deref()).await {
        Ok((q, items)) => page(
            l,
            StatusCode::OK,
            "search.title",
            &nav(&cx),
            &results_html(l, &q, &items),
        ),
        Err(Fail::Anon) => match need_full(&cx) {
            Err(r) => r,
            Ok(_) => internal(l, "search: unexpected sign-in state"),
        },
        Err(Fail::Limited) => limited(),
        Err(Fail::Db) => internal(l, "search query failed"),
    }
}

pub async fn json_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(p): Query<Params>,
) -> Response {
    let l = cx.locale;
    match run(&st, &cx, p.q.as_deref()).await {
        Ok((_, items)) => {
            let list: Vec<_> = items
                .iter()
                .map(|i| {
                    serde_json::json!({
                        "group": t(l, i.group),
                        "label": i.label,
                        "detail": i.detail,
                        "href": i.href,
                    })
                })
                .collect();
            let mut r = axum::Json(list).into_response();
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        Err(Fail::Anon) => StatusCode::UNAUTHORIZED.into_response(),
        Err(Fail::Limited) => limited(),
        Err(Fail::Db) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn script_get() -> Response {
    let mut r = SEARCH_JS.into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use qalaa_core::search::{AppHit, DomainHit, ServerHit};
    use uuid::Uuid;

    fn hits() -> Hits {
        let app = Uuid::from_u128(1);
        Hits {
            servers: vec![ServerHit {
                id: Uuid::from_u128(2),
                name: "web-1".into(),
                host: "203.0.113.7".into(),
            }],
            apps: vec![AppHit {
                id: app,
                name: "web".into(),
            }],
            domains: vec![DomainHit {
                hostname: "WEB.example.test".into(),
                app_id: app,
                app_name: "web".into(),
            }],
        }
    }

    fn groups(items: &[Item]) -> Vec<&'static str> {
        let mut g: Vec<_> = items.iter().map(|i| i.group).collect();
        g.dedup();
        g
    }

    #[test]
    fn an_owner_sees_every_group_in_order() {
        let items = build(Locale::En, Role::Owner, "zzweb", &hits());
        assert_eq!(
            groups(&items),
            [
                "search.group.servers",
                "search.group.apps",
                "search.group.domains",
                "search.group.actions"
            ]
        );
        let acts: Vec<_> = items
            .iter()
            .filter(|i| i.group == "search.group.actions")
            .collect();
        assert_eq!(acts.len(), 2);
        assert!(acts.iter().any(|i| i.href.ends_with("/logs")));
    }

    #[test]
    fn a_viewer_gets_no_deploy_or_log_actions() {
        let items = build(Locale::En, Role::Viewer, "zzweb", &hits());
        assert!(items.iter().all(|i| i.group != "search.group.actions"));
        assert!(items.iter().any(|i| i.group == "search.group.apps"));
    }

    #[test]
    fn an_admin_may_deploy_but_not_open_the_users_page() {
        let admin = build(Locale::En, Role::Admin, "user", &Hits::default());
        assert!(admin.is_empty());
        let owner = build(Locale::En, Role::Owner, "user", &Hits::default());
        assert!(owner.iter().any(|i| i.href == "/users"));
    }

    #[test]
    fn pages_match_the_arabic_label() {
        let items = build(Locale::Ar, Role::Owner, "الخوادم", &Hits::default());
        assert!(
            items
                .iter()
                .any(|i| i.group == "search.group.pages" && i.href == "/")
        );
    }

    #[test]
    fn rows_a_role_may_not_see_are_dropped_even_if_fetched() {
        let none = build(Locale::En, Role::Viewer, "zzzz", &hits());
        assert!(none.iter().all(|i| i.group != "search.group.actions"));
    }

    #[test]
    fn the_results_page_escapes_the_query_and_the_names() {
        let it = vec![item(
            "search.group.apps",
            "<b>x</b>".into(),
            "a&b".into(),
            "/apps/1".into(),
        )];
        let h = results_html(Locale::En, "\"><script>", &it);
        assert!(!h.contains("<script>") && !h.contains("<b>x"));
        assert!(h.contains("&lt;b&gt;x&lt;/b&gt;") && h.contains("a&amp;b"));
    }

    #[test]
    fn a_row_has_the_name_with_the_match_marked_and_the_detail_on_its_own_line() {
        let it = vec![item(
            "search.group.servers",
            "fra-db-1".into(),
            "fra-db-1.demo.invalid".into(),
            "/servers/1/containers".into(),
        )];
        let h = results_html(Locale::En, "DB", &it);
        assert!(
            h.contains("<span class=\"qn\">fra-<mark>db</mark>-1</span></a>"),
            "{h}"
        );
        assert!(h.contains("<span class=\"muted qd\">fra-db-1.demo.invalid</span>"));
    }

    #[test]
    fn no_hits_say_nothing_found_and_a_hostile_match_stays_escaped() {
        let h = results_html(Locale::En, "zzz", &[]);
        assert!(h.contains("<p>Nothing found.</p>"));
        assert_eq!(
            marked("a<b>c", "<b>"),
            Markup::trusted("a<mark>&lt;b&gt;</mark>c")
        );
        assert_eq!(marked("abc", "x"), Markup::trusted("abc"));
        assert_eq!(marked("abc", ""), Markup::trusted("abc"));
        assert_eq!(
            marked("\u{0627}\u{0628}c", "C"),
            Markup::trusted("\u{0627}\u{0628}<mark>c</mark>")
        );
    }
}
