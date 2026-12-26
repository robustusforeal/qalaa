//! Search across the logs of all apps the user may see. Owner and Admin only, like the
//! per-app logs, and limited to the apps of the user's limit (`AppScope`). Nothing is
//! collected or stored: a search reads the recent lines of each matching container over SSH,
//! for a window of at most a day, and matches in Rust (`qalaa_core::logsearch`). The search
//! text never reaches a shell, the number of apps, lines read and lines shown is bounded, and
//! the tasks live in a `JoinSet`, so a closed browser tab or a timeout aborts every SSH read.
//! Each search is audited with its bounds and the length of the text, never the text itself.

use crate::html;
use crate::web::markup::Markup;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::logsearch::{self, Hit, MAX_APPS, PER_APP_LINES, Window};
use qalaa_core::store::{self, ServerRecord};
use qalaa_ssh::valid_container;
use serde::Deserialize;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, who};
use crate::web::ctx::{Authed, Ctx};
use crate::web::html::{alert, esc, hidden, page};
use crate::web::state::AppState;

/// Searches running at once, over all users. More get a 429, so searches cannot pile up SSH
/// connections to the servers.
pub(in crate::web) const MAX_SEARCHES: usize = 2;
/// The whole search ends after this long; apps not answered by then count as unread.
const TOTAL: Duration = Duration::from_secs(45);
/// The audit write may wait this long; after that the result is shown and the miss is logged.
const AUDIT_WAIT: Duration = Duration::from_secs(5);

#[derive(Deserialize, Default)]
pub struct Params {
    q: Option<String>,
    app: Option<String>,
    server: Option<String>,
    range: Option<String>,
}

/// An absent or empty value is "all"; anything else must be an id.
fn opt_id(raw: Option<&str>) -> Result<Option<Uuid>, ()> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => Uuid::parse_str(s).map(Some).map_err(|_| ()),
    }
}

/// Apps this user may search: not a database, inside the user's limit.
async fn visible_apps(st: &AppState, a: &Authed) -> Result<Vec<AppRecord>, sqlx::Error> {
    let hidden = qalaa_core::database::store::ids(&st.pool).await?;
    Ok(apps::list_apps(&st.pool)
        .await?
        .into_iter()
        .filter(|app| !hidden.contains(&app.id) && a.info.scope.allows(app.id))
        .collect())
}

struct Found {
    hits: Vec<Hit>,
    searched: usize,
    unread: usize,
    capped: bool,
    /// Apps whose log read dropped older text to stay small, so a match may be missing.
    truncated: usize,
}

/// Reads and matches every target. Dropping this future aborts the SSH reads.
async fn search(
    st: &AppState,
    servers: &[ServerRecord],
    targets: Vec<AppRecord>,
    text: &str,
    window: Window,
) -> Found {
    // Apps with nothing to read (not running, or their server is gone) are dropped first, so
    // they never use up the cap.
    let readable: Vec<_> = targets
        .into_iter()
        .filter_map(|app| {
            let container = app
                .current_container
                .clone()
                .filter(|c| valid_container(c))?;
            let server = servers.iter().find(|s| s.id == app.server_id).cloned()?;
            Some((app, container, server))
        })
        .collect();
    let capped = readable.len() > MAX_APPS;
    let mut set = JoinSet::new();
    let mut unread = 0;
    let mut truncated = 0;
    for (app, container, server) in readable.into_iter().take(MAX_APPS) {
        let needle = text.to_owned();
        let docker = st.docker(&server);
        set.spawn(async move {
            let logs = docker
                .container_logs_since(&container, window.secs(), PER_APP_LINES)
                .await
                .map_err(|e| {
                    tracing::warn!("log search of {container} on {} failed: {e}", server.name);
                })?;
            Ok::<_, ()>((
                logsearch::matching(&app.name, &logs.text, &needle),
                logsearch::cut_short(logs.truncated, &logs.text),
            ))
        });
    }
    let searched = set.len();
    let mut hits = Vec::new();
    let collect = async {
        while let Some(done) = set.join_next().await {
            match done {
                Ok(Ok((h, cut))) => {
                    hits.extend(h);
                    truncated += usize::from(cut);
                }
                _ => unread += 1,
            }
        }
    };
    if tokio::time::timeout(TOTAL, collect).await.is_err() {
        unread += set.len();
        set.abort_all();
    }
    Found {
        hits,
        searched,
        unread,
        capped,
        truncated,
    }
}

fn options(l: Locale, items: &[(Uuid, &str)], chosen: Option<Uuid>) -> Markup {
    let mut out = html!(
        "<option value=\"\">{}</option>",
        esc(&t(l, "logsearch.all"))
    );
    for (id, name) in items {
        let sel = if chosen == Some(*id) { " selected" } else { "" };
        out.push(html!(
            "<option value=\"{id}\"{sel}>{}</option>",
            esc(name),
            id = id,
            sel = sel
        ));
    }
    out
}

fn range_options(l: Locale, window: Window) -> Markup {
    Window::ALL
        .iter()
        .map(|w| {
            let sel = if *w == window { " selected" } else { "" };
            html!(
                "<option value=\"{}\"{sel}>{}</option>",
                w.as_str(),
                esc(&t(l, &format!("logsearch.range.{}", w.as_str()))),
                sel = sel
            )
        })
        .collect()
}

fn form_html(
    l: Locale,
    text: &str,
    apps: &[AppRecord],
    servers: &[ServerRecord],
    csrf: &str,
    (app, server, window): (Option<Uuid>, Option<Uuid>, Window),
) -> Markup {
    let app_items: Vec<_> = apps.iter().map(|a| (a.id, a.name.as_str())).collect();
    let server_ids: Vec<Uuid> = apps.iter().map(|a| a.server_id).collect();
    let server_items: Vec<_> = servers
        .iter()
        .filter(|s| server_ids.contains(&s.id))
        .map(|s| (s.id, s.name.as_str()))
        .collect();
    html!(
        "<form method=\"post\" action=\"/logs/search\" role=\"search\" autocomplete=\"off\">{csrf_field}\
         <p><label>{text_l}<br><input type=\"search\" name=\"q\" value=\"{text}\" maxlength=\"{max}\" required autofocus></label></p>\
         <p><label>{app_l} <select name=\"app\">{apps}</select></label> \
         <label>{server_l} <select name=\"server\">{servers}</select></label> \
         <label>{range_l} <select name=\"range\">{ranges}</select></label> \
         <button type=\"submit\">{go}</button></p></form>",
        csrf_field = hidden("csrf", csrf),
        text_l = esc(&t(l, "logsearch.text")),
        text = esc(text),
        max = logsearch::MAX_TEXT,
        app_l = esc(&t(l, "logsearch.app")),
        apps = options(l, &app_items, app),
        server_l = esc(&t(l, "logsearch.server")),
        servers = options(l, &server_items, server),
        range_l = esc(&t(l, "logsearch.range")),
        ranges = range_options(l, window),
        go = esc(&t(l, "logsearch.go")),
    )
}

fn results_html(l: Locale, f: &Found, shown: &[Hit], more: bool) -> Markup {
    let mut out = Markup::default();
    if f.capped {
        out.push(html!("<p>{}</p>", esc(&t(l, "logsearch.capped"))));
    }
    if f.truncated > 0 {
        out.push(html!(
            "<p role=\"status\">{}: {}</p>",
            esc(&t(l, "logsearch.truncated")),
            f.truncated
        ));
    }
    if f.unread > 0 {
        out.push(html!(
            "<p role=\"status\">{}: {}</p>",
            esc(&t(l, "logsearch.unread")),
            f.unread
        ));
    }
    if shown.is_empty() {
        out.push(html!("<p>{}</p>", esc(&t(l, "logsearch.empty"))));
        return out;
    }
    if more {
        out.push(html!("<p>{}</p>", esc(&t(l, "logsearch.more"))));
    }
    out.push("<table><tbody>");
    for h in shown {
        out.push(html!(
            "<tr><td>{}</td><td><code dir=\"ltr\">{}</code></td></tr>",
            esc(&h.app),
            esc(&h.line)
        ));
    }
    out.push("</tbody></table>");
    out
}

/// The empty form. The text is never read from the URL: it travels only in a POST body, so it
/// stays out of browser history and the access logs of any proxy.
pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(p): Query<Params>,
) -> Response {
    handle(st, cx, p, false).await
}

pub async fn post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(p): Form<Params>,
) -> Response {
    handle(st, cx, p, true).await
}

async fn handle(st: AppState, cx: Ctx, p: Params, searching: bool) -> Response {
    let a = match authorize(&st, &cx, Action::ViewLogs, "logs").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let (visible, servers) =
        match tokio::try_join!(visible_apps(&st, a), store::list_server_records(&st.pool)) {
            Ok(v) => v,
            Err(e) => {
                return internal(l, format_args!("log search: lists not read: {e}"));
            }
        };
    let head = html!(
        "<p>{}</p><p class=\"banner\" role=\"status\">{}</p>",
        esc(&t(l, "logsearch.intro")),
        esc(&t(l, "logsearch.banner"))
    );
    let shown = |status: StatusCode, text: &str, sel, inner: &Markup| {
        let body = html!(
            "{head}{}{inner}",
            form_html(l, text, &visible, &servers, &cx.csrf, sel),
            head = head,
            inner = inner
        );
        page(l, status, "logsearch.title", &nav(&cx), &body)
    };
    let (app, server, window) = (
        opt_id(p.app.as_deref()),
        opt_id(p.server.as_deref()),
        Window::parse(p.range.as_deref()),
    );
    let (Ok(app), Ok(server), Some(window)) = (app, server, window) else {
        return shown(
            StatusCode::BAD_REQUEST,
            "",
            (None, None, Window::Hour1),
            &alert(l, "logsearch.invalid"),
        );
    };
    let sel = (app, server, window);
    let text = p.q.as_deref().filter(|_| searching);
    let Some(text) = text.and_then(logsearch::normalize_text) else {
        return shown(StatusCode::OK, "", sel, &Markup::default());
    };
    // A chosen app outside the user's limit is simply not in `visible`, so it finds nothing.
    let targets: Vec<AppRecord> = visible
        .iter()
        .filter(|x| app.is_none_or(|id| x.id == id) && server.is_none_or(|id| x.server_id == id))
        .cloned()
        .collect();
    let Ok(slot) = st.log_search_slots.try_acquire() else {
        return (StatusCode::TOO_MANY_REQUESTS, "too many searches").into_response();
    };
    let mut found = search(&st, &servers, targets, &text, window).await;
    let matches = found.hits.len();
    let (shown_hits, more) = logsearch::merge(std::mem::take(&mut found.hits));
    let audited = tokio::time::timeout(
        AUDIT_WAIT,
        audit(
            &st,
            who(a),
            actions::LOGS_SEARCH,
            "logs",
            Outcome::Success,
            serde_json::json!({
                "apps": found.searched,
                "unread": found.unread,
                "range": window.as_str(),
                "text_len": text.chars().count(),
                "matches": matches,
                "app": app,
                "server": server,
            }),
        ),
    )
    .await;
    if audited.is_err() {
        tracing::error!("audit of a log search timed out");
    }
    // Held through the audit write (or its timeout), so at most MAX_SEARCHES audits can wait on
    // the database at once and searches cannot fill the connection pool.
    drop(slot);
    shown(
        StatusCode::OK,
        &text,
        sel,
        &results_html(l, &found, &shown_hits, more),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filter_is_an_id_or_empty_and_nothing_else() {
        let id = Uuid::from_u128(7);
        assert_eq!(opt_id(None), Ok(None));
        assert_eq!(opt_id(Some(" ")), Ok(None));
        assert_eq!(opt_id(Some(&id.to_string())), Ok(Some(id)));
        assert!(opt_id(Some("web; id")).is_err());
    }

    #[test]
    fn results_are_escaped_and_the_empty_case_says_so() {
        let f = Found {
            hits: Vec::new(),
            searched: 1,
            unread: 0,
            capped: false,
            truncated: 0,
        };
        let hit = Hit {
            at: "t".into(),
            app: "<b>app</b>".into(),
            line: "<script>x</script>".into(),
        };
        let html = results_html(Locale::En, &f, std::slice::from_ref(&hit), false);
        assert!(!html.contains("<script>") && !html.contains("<b>app"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(results_html(Locale::En, &f, &[], false).contains("<p>"));
    }
}
