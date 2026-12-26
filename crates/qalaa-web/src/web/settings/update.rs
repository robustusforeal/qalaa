//! The panel's own update, from the settings page. The panel only reads the release list
//! and writes a request file; it never replaces its own program. A root-run script on the
//! host (docs/self-update.md) takes the request, backs up the database, installs the
//! release, checks the health endpoint and rolls back if it fails, and writes a result file
//! that this page shows. Only the configured https release address is ever fetched, through
//! the same guarded client as the sign-in code (public addresses only, no redirects, size
//! and time caps). The check runs in the background, so no page waits for the network.

use crate::html;
use crate::web::markup::Markup;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::Form;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::history::{self, MAX_RETENTION_DAYS, MIN_RETENTION_DAYS};
use qalaa_core::i18n::t;
use qalaa_core::update::store as update_store;
use qalaa_core::update::{self, Release, Request, Source};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::auth::oidc_http;
use crate::web::common::{audit, authorize, internal, nav, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{alert, esc, form, hidden, page, redirect, submit};
use crate::web::state::AppState;

/// How long a fetched release list is used before a page asks for a new one.
const FRESH: Duration = Duration::from_secs(3600);
/// After a failed check, the next try waits this long.
const RETRY: Duration = Duration::from_secs(300);
/// Most bytes of the release list that are read.
const MAX_LIST: usize = 2 << 20;
const DEFAULT_DIR: &str = "/var/lib/qalaa/update";
const DEFAULT_RESULT_DIR: &str = "/var/lib/qalaa-update";

#[derive(Default)]
struct Cache {
    /// The last good release list, as the server sent it.
    body: Option<Vec<u8>>,
    /// When the last try ended, good or bad.
    tried: Option<Instant>,
    failed: bool,
    in_flight: bool,
}

/// What the update page keeps between requests.
#[derive(Default)]
pub struct Releases {
    cache: Mutex<Cache>,
    /// One publication at a time, so two submissions cannot both pass the pending check.
    publish: Mutex<()>,
}

impl Releases {
    fn lock(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn dir() -> PathBuf {
    std::env::var("QALAA_UPDATE_DIR")
        .ok()
        .filter(|d| d.starts_with('/'))
        .map_or_else(|| PathBuf::from(DEFAULT_DIR), PathBuf::from)
}

/// Where the host script writes its result. Root owns it: the panel's own user can read it
/// but cannot swap it, so the script never writes through a path the panel controls.
fn result_dir() -> PathBuf {
    std::env::var("QALAA_UPDATE_RESULT_DIR")
        .ok()
        .filter(|d| d.starts_with('/'))
        .map_or_else(|| PathBuf::from(DEFAULT_RESULT_DIR), PathBuf::from)
}

fn source() -> Result<Source, &'static str> {
    update::source_from(std::env::var("QALAA_UPDATE_URL").ok().as_deref())
}

/// Starts a background fetch when the list is old and none is running.
fn refresh_if_stale(releases: &Arc<Releases>, url: String) {
    {
        let mut c = releases.lock();
        let wait = if c.failed { RETRY } else { FRESH };
        let stale = c.tried.is_none_or(|t| t.elapsed() >= wait);
        if c.in_flight || !stale {
            return;
        }
        c.in_flight = true;
    }
    let releases = releases.clone();
    tokio::spawn(async move {
        let got = oidc_http::get(&url, MAX_LIST).await;
        let mut c = releases.lock();
        c.in_flight = false;
        c.tried = Some(Instant::now());
        match got {
            Ok(body) => {
                c.body = Some(body);
                c.failed = false;
            }
            Err(e) => {
                tracing::warn!("update check failed: {e:?}");
                c.failed = true;
            }
        }
    });
}

enum Check {
    Off,
    BadUrl,
    Unchecked,
    Failed,
    Done(Option<Release>),
}

/// What the page knows now, and a refresh for the next visit when it is stale.
fn check_now(releases: &Arc<Releases>, prereleases: bool) -> Check {
    let url = match source() {
        Ok(Source::Url(u)) => u,
        Ok(Source::Off) => return Check::Off,
        Err(_) => return Check::BadUrl,
    };
    refresh_if_stale(releases, url);
    let c = releases.lock();
    match &c.body {
        Some(body) => match update::pick_release(body, prereleases, std::env::consts::ARCH) {
            Ok(r) => Check::Done(r),
            Err(_) => Check::Failed,
        },
        None if c.failed => Check::Failed,
        None => Check::Unchecked,
    }
}

async fn read_result() -> Option<String> {
    let path = result_dir().join("result");
    tokio::task::spawn_blocking(move || std::fs::read_to_string(path).ok())
        .await
        .ok()
        .flatten()
}

/// An `active` marker older than this is a crashed run, not a running one.
const ACTIVE_MAX: Duration = Duration::from_secs(1800);

/// A request the script has not taken after this long is reported as not picked up.
const PICKUP_MAX: Duration = Duration::from_secs(300);

fn older_than(file: &Path, limit: Duration) -> bool {
    std::fs::metadata(file)
        .and_then(|m| m.modified())
        .is_ok_and(|at| at.elapsed().is_ok_and(|age| age >= limit))
}

/// The host setup (docs/self-update.md) creates the result folder. Without it nothing on the
/// host takes a request.
fn updater_installed() -> bool {
    result_dir().is_dir()
}

/// An update is pending while its request waits, and while the script runs: the script
/// removes the request first and keeps `active` in its result folder until it ends.
fn is_pending() -> bool {
    if dir().join("request").exists() {
        return true;
    }
    std::fs::metadata(result_dir().join("active"))
        .and_then(|m| m.modified())
        .is_ok_and(|at| at.elapsed().is_ok_and(|age| age < ACTIVE_MAX))
}

async fn pending() -> bool {
    tokio::task::spawn_blocking(is_pending)
        .await
        .unwrap_or(false)
}

/// Publishes the request if nothing is pending: `Ok(false)` when something is. The file is
/// written under a name of its own, then renamed, so the script never sees a partial one.
async fn publish_request(releases: Arc<Releases>, id: Uuid, text: String) -> std::io::Result<bool> {
    let d = dir();
    tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
        let _one = releases
            .publish
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if is_pending() {
            return Ok(false);
        }
        let tmp = d.join(format!("request-{}", id.simple()));
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, d.join("request"))?;
        Ok(true)
    })
    .await
    .map_err(std::io::Error::other)?
}

fn row(l: qalaa_core::i18n::Locale, k: &str, v: &Markup) -> Markup {
    html!(
        "<tr><th scope=\"row\">{}</th><td>{v}</td></tr>",
        esc(&t(l, k)),
        v = v
    )
}

fn last_result(l: qalaa_core::i18n::Locale, text: Option<String>) -> Markup {
    let head = html!("<h2>{}</h2>", esc(&t(l, "update.last.title")));
    let Some(o) = text.as_deref().and_then(update::parse_result) else {
        return html!(
            "{head}<p>{}</p>",
            esc(&t(l, "update.last.none")),
            head = head
        );
    };
    let backup = if o.backup.is_empty() {
        html!("-")
    } else {
        html!("<span class=\"mono\" dir=\"ltr\">{}</span>", esc(&o.backup))
    };
    let signature = if o.signature.is_empty() {
        html!("-")
    } else {
        esc(&t(l, &format!("update.signature.{}", o.signature)))
    };
    html!(
        "{head}<table>{}{}{}{}{}{}</table>",
        row(l, "update.last.version", &esc(&o.version)),
        row(l, "update.last.status", &esc(&t(l, o.status.key()))),
        row(
            l,
            "update.last.code",
            &esc(&t(l, &format!("update.code.{}", o.code)))
        ),
        row(l, "update.last.backup", &backup),
        row(l, "update.last.signature", &signature),
        row(l, "update.last.finished", &esc(&o.finished)),
        head = head,
    )
}

async fn render(st: &AppState, cx: &Ctx, status: StatusCode, error_key: Option<&str>) -> Response {
    let l = cx.locale;
    let prereleases = match update_store::prereleases(&st.pool).await {
        Ok(v) => v,
        Err(e) => {
            return internal(l, format_args!("read update settings failed: {e}"));
        }
    };
    let waiting = pending().await;
    let installed = updater_installed();
    let stale = older_than(&dir().join("request"), PICKUP_MAX);
    let last = read_result().await;
    let mut body = Markup::default();
    if let Some(k) = error_key {
        body.push(alert(l, k));
    }
    body.push(html!("<p>{}</p>", esc(&t(l, "update.intro"))));
    body.push(html!(
        "<table>{}</table>",
        row(l, "update.current", &esc(update::CURRENT))
    ));
    let mut apply = Markup::default();
    let state = match check_now(&st.releases, prereleases) {
        Check::Off => t(l, "update.state.off"),
        Check::BadUrl => t(l, "update.state.bad_url"),
        Check::Unchecked => t(l, "update.state.unchecked"),
        Check::Failed => t(l, "update.state.failed"),
        Check::Done(None) => t(l, "update.state.none"),
        Check::Done(Some(r)) => {
            let newer = update::is_newer(update::CURRENT, &r.version);
            body.push(html!(
                "<table>{}{}</table><h3>{}</h3><pre class=\"mono\" dir=\"auto\">{}</pre>",
                row(l, "update.latest", &esc(&r.tag)),
                row(l, "update.published", &esc(&r.published)),
                esc(&t(l, "update.notes")),
                esc(&r.notes),
            ));
            match (newer, &r.asset, waiting) {
                (false, ..) => t(l, "update.state.current"),
                (true, None, _) => t(l, "update.state.no_asset"),
                (true, Some(_), true) => t(l, "update.pending"),
                (true, Some(_), false) if !installed => t(l, "update.no_updater"),
                (true, Some(_), false) => {
                    let inner = html!(
                        "{}<p><label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required> {}</label></p>{}",
                        hidden("tag", &r.tag),
                        esc(&t(l, "update.apply.confirm").replace("{version}", &r.tag)),
                        submit(l, "update.apply"),
                    );
                    apply = form("/settings/update/apply", &cx.csrf, &inner);
                    t(l, "update.state.available")
                }
            }
        }
    };
    body.push(html!("<p>{}</p>{apply}", esc(&state), apply = apply));
    if stale {
        body.push(html!(
            "<p>{}</p>{}",
            esc(&t(l, "update.stale")),
            form(
                "/settings/update/cancel",
                &cx.csrf,
                &submit(l, "update.cancel")
            )
        ));
    }
    let checked = if prereleases { " checked" } else { "" };
    let settings = html!(
        "<p><label><input type=\"checkbox\" name=\"prereleases\" value=\"yes\"{checked}> {}</label></p>{}",
        esc(&t(l, "update.settings.prereleases")),
        submit(l, "update.settings.save"),
        checked = checked,
    );
    body.push(html!(
        "<h2>{}</h2>{}",
        esc(&t(l, "update.settings.title")),
        form("/settings/update", &cx.csrf, &settings)
    ));
    let days = match history::retention_days(&st.pool).await {
        Ok(d) => d.unwrap_or(0),
        Err(e) => return internal(l, format_args!("read history retention failed: {e}")),
    };
    let history_form = html!(
        "<p><label>{} <input type=\"number\" name=\"days\" min=\"0\" max=\"{MAX_RETENTION_DAYS}\" value=\"{days}\" required></label></p>{}",
        esc(&t(l, "update.history.days")),
        submit(l, "update.settings.save"),
        MAX_RETENTION_DAYS = MAX_RETENTION_DAYS,
        days = days,
    );
    body.push(html!(
        "<h2>{}</h2><p>{}</p>{}",
        esc(&t(l, "update.history.title")),
        esc(&t(l, "update.history.intro")),
        form("/settings/update/history", &cx.csrf, &history_form)
    ));
    body.push(last_result(l, last));
    page(l, status, "update.title", &nav(cx), &body)
}

pub async fn get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageUpdates, "update").await {
        return r;
    }
    render(&st, &cx, StatusCode::OK, None).await
}

#[derive(Deserialize)]
pub struct SettingsForm {
    #[serde(default)]
    prereleases: String,
}

pub async fn settings_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<SettingsForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageUpdates, "update").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let on = !f.prereleases.is_empty();
    if let Err(e) = update_store::set_prereleases(&st.pool, on).await {
        return internal(cx.locale, format_args!("save update settings failed: {e}"));
    }
    audit(
        &st,
        who(a),
        actions::UPDATE_SETTINGS_SET,
        "update",
        Outcome::Success,
        serde_json::json!({ "prereleases": on }),
    )
    .await;
    redirect("/settings/update")
}

#[derive(Deserialize)]
pub struct HistoryForm {
    days: String,
}

/// `0` keeps everything (`Some(None)`); `None` is a value that is refused.
fn parse_history_days(value: &str) -> Option<Option<u32>> {
    let days: u32 = value.trim().parse().ok()?;
    if days == 0 {
        return Some(None);
    }
    (MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS)
        .contains(&days)
        .then_some(Some(days))
}

pub async fn history_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<HistoryForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageUpdates, "update").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(days) = parse_history_days(&f.days) else {
        return render(
            &st,
            &cx,
            StatusCode::BAD_REQUEST,
            Some("update.history.bad"),
        )
        .await;
    };
    if let Err(e) = history::set_retention_days(&st.pool, days).await {
        return internal(
            cx.locale,
            format_args!("save history retention failed: {e}"),
        );
    }
    audit(
        &st,
        who(a),
        actions::UPDATE_SETTINGS_SET,
        "update",
        Outcome::Success,
        serde_json::json!({ "history_days": days }),
    )
    .await;
    redirect("/settings/update")
}

#[derive(Deserialize)]
pub struct ApplyForm {
    tag: String,
    #[serde(default)]
    confirm: String,
}

pub async fn apply_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<ApplyForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageUpdates, "update").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    if st.cfg.demo || f.confirm.is_empty() {
        return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, "update.invalid");
    }
    let prereleases = match update_store::prereleases(&st.pool).await {
        Ok(v) => v,
        Err(e) => {
            return internal(l, format_args!("read update settings failed: {e}"));
        }
    };
    // The release comes from the saved list and the request is built from it. The posted
    // tag only has to agree, so a page that is out of date cannot start another version.
    let Check::Done(Some(release)) = check_now(&st.releases, prereleases) else {
        return refused(&cx, StatusCode::CONFLICT, "update.changed");
    };
    if release.tag != f.tag || !update::is_newer(update::CURRENT, &release.version) {
        return refused(&cx, StatusCode::CONFLICT, "update.changed");
    }
    let Some(req) = Request::for_release(Uuid::new_v4(), &release) else {
        return refused(&cx, StatusCode::CONFLICT, "update.state.no_asset");
    };
    if !updater_installed() {
        return refused(&cx, StatusCode::CONFLICT, "update.no_updater");
    }
    match publish_request(st.releases.clone(), req.id, req.render()).await {
        Ok(true) => {}
        Ok(false) => return refused(&cx, StatusCode::CONFLICT, "update.pending"),
        Err(e) => {
            tracing::error!("write update request failed: {e}");
            return refused(
                &cx,
                StatusCode::INTERNAL_SERVER_ERROR,
                "update.write_failed",
            );
        }
    }
    audit(
        &st,
        who(a),
        actions::UPDATE_REQUEST,
        "update",
        Outcome::Success,
        serde_json::json!({
            "request": req.id, "from": update::CURRENT, "to": req.version,
            "asset": req.asset, "sha256": req.sha256,
        }),
    )
    .await;
    redirect("/settings/update")
}

/// Withdraws a request that the host has not taken.
pub async fn cancel_post(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ManageUpdates, "update").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match tokio::fs::remove_file(dir().join("request")).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return redirect("/settings/update"),
        Err(e) => {
            tracing::error!("cancel update request failed: {e}");
            return refused(
                &cx,
                StatusCode::INTERNAL_SERVER_ERROR,
                "update.write_failed",
            );
        }
    }
    audit(
        &st,
        who(a),
        actions::UPDATE_CANCEL,
        "update",
        Outcome::Success,
        serde_json::json!({}),
    )
    .await;
    redirect("/settings/update")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_days_are_zero_or_within_bounds() {
        assert_eq!(parse_history_days("0"), Some(None));
        assert_eq!(parse_history_days("30"), Some(Some(30)));
        assert_eq!(parse_history_days("3650"), Some(Some(3650)));
        for bad in ["29", "3651", "-1", "", "month"] {
            assert_eq!(parse_history_days(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_an_old_request_counts_as_not_picked_up() {
        let file = std::env::temp_dir().join(format!("qalaa-req-{}", Uuid::new_v4().simple()));
        assert!(!older_than(&file, Duration::ZERO), "no request");
        std::fs::write(&file, "x").unwrap();
        assert!(older_than(&file, Duration::ZERO));
        assert!(!older_than(&file, PICKUP_MAX));
        std::fs::remove_file(file).unwrap();
    }
}
