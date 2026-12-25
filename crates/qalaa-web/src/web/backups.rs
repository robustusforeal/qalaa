//! Backup pages: storage settings, targets, the list of backups and drills, "back up
//! now", "restore drill now", and the Owner-only decrypted download. Owner and Admin
//! write, Viewer reads. Every form carries the CSRF token (the middleware checks it) and
//! every change is audited without any secret in the record.

use std::collections::HashMap;

use axum::Form;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::backup::schedule::Frequency;
use qalaa_core::backup::sigv4::iso_date;
use qalaa_core::backup::spec::Kind;
use qalaa_core::backup::store::download_decrypted;
use qalaa_core::backups::{
    self, BackupRow, DrillRow, KeptBackup, NewStorage, Target, TargetInput, backup_context,
    validate_target,
};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store;
use serde::Deserialize;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::actions;
use super::backup_worker::now_secs;
use super::common::{audit, authorize, internal, nav, not_found, who};
use super::confirm;
use super::ctx::Ctx;
use super::html::{
    alert, anchored, empty_section, esc, field, fieldset, form, form_l, hidden, latest_note, named,
    page, redirect, submit, submit_danger, submit_quiet, time,
};
use super::s3::S3Store;
use super::state::AppState;

const LIST_BACKUPS: i64 = 30;
const LIST_DRILLS: i64 = 20;

/// `2026-12-09 03:30` in UTC.
pub(super) fn when(secs: i64) -> String {
    let iso = iso_date(secs);
    format!("{} {}", &iso[..10], &iso[11..16])
}

pub(super) fn when_opt(secs: Option<i64>) -> String {
    secs.map_or_else(|| "-".to_owned(), when)
}

pub(super) fn human_size(bytes: i64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn select(name: &str, options: &[(String, String)], selected: &str) -> String {
    let opts: String = options
        .iter()
        .map(|(v, label)| {
            format!(
                "<option value=\"{}\"{}>{}</option>",
                esc(v),
                if v == selected { " selected" } else { "" },
                esc(label)
            )
        })
        .collect();
    format!("<select name=\"{}\">{opts}</select>", esc(name))
}

fn labelled(l: Locale, key: &str, control: &str) -> String {
    format!("<p><label>{}<br>{control}</label></p>", esc(&t(l, key)))
}

fn schedule_text(l: Locale, tg: &Target) -> String {
    match tg.schedule.frequency {
        Frequency::Daily => format!(
            "{} {:02}:{:02} UTC",
            t(l, "backups.freq.daily"),
            tg.schedule.hour,
            tg.schedule.minute
        ),
        Frequency::Hourly => format!(
            "{} :{:02} UTC",
            t(l, "backups.freq.hourly"),
            tg.schedule.minute
        ),
    }
}

fn status_text(l: Locale, key_prefix: &str, status: &str, code: Option<&str>) -> String {
    let base = t(l, &format!("{key_prefix}.{status}"));
    match code {
        Some(c) => format!("{base} ({})", t(l, &format!("backups.code.{c}"))),
        None => base,
    }
}

// ---- main page -------------------------------------------------------------

struct View<'a> {
    actor: &'a super::ctx::Authed,
    st: &'a AppState,
    cx: &'a Ctx,
    can_manage: bool,
    can_download: bool,
    can_restore: bool,
    /// The kind whose fields the add-target form draws.
    kind: &'static str,
    /// Set on an "older" page: the backups listed are those older than this one.
    before: Option<Uuid>,
}

async fn render(v: &View<'_>, status: StatusCode, error_key: Option<&str>) -> Response {
    let (st, cx, l) = (v.st, v.cx, v.cx.locale);
    let loaded = tokio::try_join!(
        backups::get_storage(&st.pool),
        backups::list_targets(&st.pool),
        backups::list_backups(&st.pool, LIST_BACKUPS, v.before),
        backups::list_drills(&st.pool, LIST_DRILLS),
        backups::last_success_times(&st.pool),
        qalaa_core::apps::list_apps(&st.pool),
        store::list_server_records(&st.pool),
    );
    let (storage, targets, recent, drills, last, apps, servers) = match loaded {
        Ok(x) => x,
        Err(e) => {
            tracing::error!("backups page: {e}");
            return internal(l);
        }
    };
    let mut body = String::new();
    if let Some(k) = error_key {
        body.push_str(&alert(l, k));
    }
    body.push_str(&format!("<p>{}</p>", esc(&t(l, "backups.intro"))));
    body.push_str(&match &storage {
        Some(s) => format!(
            "<p>{}: <span class=\"mono\">{} / {}</span> <a href=\"/backups/storage\">{}</a></p>",
            esc(&t(l, "backups.storage.title")),
            esc(&s.endpoint),
            esc(&s.bucket),
            esc(&t(l, "backups.storage.edit")),
        ),
        None => format!(
            "{} <a href=\"/backups/storage\">{}</a>",
            alert(l, "backups.storage.missing"),
            esc(&t(l, "backups.storage.edit")),
        ),
    });
    body.push_str(&format!(
        "<p><a href=\"/backups/audit\">{}</a></p>",
        esc(&t(l, "backups.audit.title"))
    ));

    body.push_str(&format!("<h2>{}</h2>", esc(&t(l, "backups.targets"))));
    if targets.is_empty() {
        body.push_str(&empty_section(
            l,
            v.can_manage,
            "backups.targets.empty_title",
            "backups.targets.empty",
            "#add-target",
            "backups.add",
        ));
    } else {
        let rows: String = targets
            .iter()
            .map(|tg| {
                let times = last.get(&tg.id).copied().unwrap_or((None, None));
                let actions = if v.can_manage {
                    let row = format!("{} {}", tg.app_name, tg.name);
                    let one = |path: &str, button: String| {
                        form(&format!("/backups/targets/{}/{path}", tg.id), &cx.csrf, &button)
                    };
                    format!(
                        "{}{}{}{}{}",
                        named(
                            format!(
                                "<a href=\"/backups/targets/{}/edit\">{}</a>",
                                tg.id,
                                esc(&t(l, "backups.edit"))
                            ),
                            &row
                        ),
                        if tg.enabled {
                            one("pause", named(submit_quiet(l, "backups.pause"), &row))
                        } else {
                            one("resume", named(submit_quiet(l, "backups.resume"), &row))
                        },
                        one("run", named(submit_quiet(l, "backups.run_now"), &row)),
                        one("drill", named(submit_quiet(l, "backups.drill_now"), &row)),
                        one("remove", named(submit_danger(l, "backups.remove"), &row)),
                    )
                } else {
                    String::new()
                };
                format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{actions}</td></tr>",
                    esc(&tg.app_name),
                    esc(&tg.name),
                    esc(&kind_text(l, tg)),
                    esc(&if tg.enabled {
                        schedule_text(l, tg)
                    } else {
                        format!("{} ({})", schedule_text(l, tg), t(l, "backups.paused"))
                    }),
                    tg.retention,
                    esc(&when_opt(times.0)),
                    esc(&when_opt(times.1)),
                )
            })
            .collect();
        body.push_str(&format!(
            "<table id=\"backup-targets\"><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>",
            esc(&t(l, "backups.col.app")),
            esc(&t(l, "backups.col.name")),
            esc(&t(l, "backups.col.kind")),
            esc(&t(l, "backups.col.schedule")),
            esc(&t(l, "backups.col.retention")),
            esc(&t(l, "backups.col.last_backup")),
            esc(&t(l, "backups.col.last_drill")),
        ));
    }
    if v.can_manage {
        body.push_str(&target_form(l, &cx.csrf, &apps, &servers, v.kind));
    }

    body.push_str(&format!("<h2>{}</h2>", esc(&t(l, "backups.list"))));
    let restorable: Vec<Uuid> = targets.iter().map(|tg| tg.id).collect();
    let to_targets = v.can_manage && !targets.is_empty();
    body.push_str(&backups_table(v, &recent, &restorable, to_targets));
    if let Some(last) = recent.last()
        && i64::try_from(recent.len()).is_ok_and(|n| n == LIST_BACKUPS)
    {
        body.push_str(&format!(
            "<p><a href=\"/backups?before={}\">{}</a></p>",
            last.id,
            esc(&t(l, "list.older"))
        ));
    }
    if v.can_download {
        match backups::list_kept(&st.pool).await {
            Ok(kept) => body.push_str(&kept_table(l, &kept)),
            Err(e) => {
                tracing::error!("backups page: {e}");
                return internal(l);
            }
        }
    }
    body.push_str(&format!("<h2>{}</h2>", esc(&t(l, "backups.drills"))));
    body.push_str(&drills_table(l, &drills, to_targets));
    body.push_str(&latest_note(l, drills.len(), LIST_DRILLS));
    page(l, status, "backups.title", &nav(cx), &body)
}

/// The kind, and for a volume whether the app is paused while it is copied or the copy
/// may be inconsistent.
fn kind_text(l: Locale, tg: &Target) -> String {
    let kind = t(l, &format!("backups.kind.{}", tg.kind.as_str()));
    match (tg.kind, tg.pause_app) {
        (Kind::Volume, true) => format!("{kind} ({})", t(l, "backups.volume.paused")),
        (Kind::Volume, false) => format!("{kind} ({})", t(l, "backups.volume.live")),
        _ => kind,
    }
}

/// `to_targets` says the page has targets the empty state can point at.
fn backups_table(v: &View<'_>, rows: &[BackupRow], postgres: &[Uuid], to_targets: bool) -> String {
    let l = v.cx.locale;
    if rows.is_empty() {
        return empty_section(
            l,
            to_targets,
            "backups.list.empty_title",
            "backups.list.empty",
            "#backup-targets",
            "backups.list.empty_action",
        );
    }
    let body: String = rows
        .iter()
        .map(|b| {
            let dl = if v.can_download && b.status == "succeeded" {
                format!(
                    "<a href=\"/backups/files/{}/download\">{}</a>",
                    b.id,
                    esc(&t(l, "backups.download"))
                )
            } else {
                String::new()
            };
            let restore = if v.can_restore && b.status == "succeeded" && postgres.contains(&b.target_id)
            {
                format!(
                    " <a href=\"/backups/files/{}/restore\">{}</a>",
                    b.id,
                    esc(&t(l, "backups.restore"))
                )
            } else {
                String::new()
            };
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td><td>{dl}{restore}</td></tr>",
                time(&when(b.created_at)),
                esc(&format!("{} / {}", b.app_name, b.target_name)),
                esc(&status_text(l, "backups.status", &b.status, b.error_code.as_deref())),
                esc(&t(l, &format!("backups.trigger.{}", b.trigger))),
                esc(&b.size_bytes.map_or_else(|| "-".to_owned(), human_size)),
                esc(&b.sha256.as_deref().map_or_else(|| "-".to_owned(), |s| s[..16].to_owned())),
            )
        })
        .collect();
    format!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{body}</tbody></table>",
        esc(&t(l, "backups.col.time")),
        esc(&t(l, "backups.col.target")),
        esc(&t(l, "backups.col.status")),
        esc(&t(l, "backups.col.trigger")),
        esc(&t(l, "backups.col.size")),
        esc(&t(l, "backups.col.sha256")),
    )
}

/// Backups of apps and databases that were deleted with their records kept.
fn kept_table(l: Locale, rows: &[KeptBackup]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let body: String = rows
        .iter()
        .map(|b| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><a href=\"/backups/files/{}/download\">{}</a></td></tr>",
                time(&when(b.created_at)),
                esc(&format!("{} / {}", b.app_name, b.target_name)),
                esc(&human_size(b.size_bytes)),
                b.id,
                esc(&t(l, "backups.download"))
            )
        })
        .collect();
    format!(
        "<h2>{}</h2><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{body}</tbody></table>",
        esc(&t(l, "backups.kept")),
        esc(&t(l, "backups.col.time")),
        esc(&t(l, "backups.col.target")),
        esc(&t(l, "backups.col.size")),
    )
}

fn drills_table(l: Locale, rows: &[DrillRow], to_targets: bool) -> String {
    if rows.is_empty() {
        return empty_section(
            l,
            to_targets,
            "backups.drills.empty_title",
            "backups.drills.empty",
            "#backup-targets",
            "backups.drills.empty_action",
        );
    }
    let body: String = rows
        .iter()
        .map(|d| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                time(&when(d.created_at)),
                esc(&format!("{} / {}", d.app_name, d.target_name)),
                esc(&status_text(
                    l,
                    "backups.drill",
                    &d.status,
                    d.error_code.as_deref()
                )),
                esc(&t(l, &format!("backups.trigger.{}", d.trigger))),
                d.rows_checked
                    .map_or_else(|| "-".to_owned(), |n| n.to_string()),
            )
        })
        .collect();
    format!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{body}</tbody></table>",
        esc(&t(l, "backups.col.time")),
        esc(&t(l, "backups.col.target")),
        esc(&t(l, "backups.col.status")),
        esc(&t(l, "backups.col.trigger")),
        esc(&t(l, "backups.col.rows")),
    )
}

/// The three kinds a target can have, in the order the type list shows them.
const KINDS: [&str; 3] = ["postgres", "mysql", "volume"];

/// The kind named in the address, or the first one when it is missing or unknown.
fn known_kind(s: &str) -> &'static str {
    KINDS.iter().copied().find(|k| *k == s).unwrap_or(KINDS[0])
}

/// The fields that describe where the data lives. They differ by kind, so only the ones
/// of the chosen kind are drawn.
fn source_fields(l: Locale, kind: &str) -> String {
    let ltr = "dir=\"ltr\"";
    let text = |key: &str, name: &str, max: u32| {
        field(
            l,
            key,
            name,
            "text",
            "",
            &format!("maxlength=\"{max}\" {ltr}"),
        )
    };
    if kind == "volume" {
        return format!(
            "{}<p><label><input type=\"checkbox\" name=\"pause_app\" value=\"1\"> {}</label> <small>{}</small></p>",
            text("backups.field.volume", "volume", 128),
            esc(&t(l, "backups.field.pause_app")),
            esc(&t(l, "backups.volume.hint")),
        );
    }
    let mut out = [
        text("backups.field.container", "container", 128),
        text("backups.field.db_name", "db_name", 63),
        text("backups.field.db_user", "db_user", 63),
    ]
    .concat();
    if kind == "mysql" {
        out.push_str(&field(
            l,
            "backups.field.password_env",
            "password_env",
            "text",
            "MYSQL_ROOT_PASSWORD",
            &format!("maxlength=\"63\" {ltr}"),
        ));
    }
    out
}

pub(super) fn schedule_fields(l: Locale, tg: Option<&Target>) -> String {
    let (freq, hour, minute, retention) = tg.map_or(("daily", 3, 0, 7), |t| {
        (
            t.schedule.frequency.as_str(),
            t.schedule.hour,
            t.schedule.minute,
            t.retention,
        )
    });
    let freqs: Vec<(String, String)> = ["daily", "hourly"]
        .iter()
        .map(|k| ((*k).to_owned(), t(l, &format!("backups.freq.{k}"))))
        .collect();
    [
        labelled(
            l,
            "backups.field.frequency",
            &select("frequency", &freqs, freq),
        ),
        field(
            l,
            "backups.field.hour",
            "hour",
            "number",
            &hour.to_string(),
            "min=\"0\" max=\"23\"",
        ),
        field(
            l,
            "backups.field.minute",
            "minute",
            "number",
            &minute.to_string(),
            "min=\"0\" max=\"59\"",
        ),
        field(
            l,
            "backups.field.retention",
            "retention",
            "number",
            &retention.to_string(),
            "min=\"1\" max=\"365\" required",
        ),
    ]
    .concat()
}

fn drill_image_of(kind: &str) -> &'static str {
    Kind::parse(kind).unwrap_or(Kind::Postgres).drill_image()
}

pub(super) fn drill_fields(
    l: Locale,
    drill_srv: &[(String, String)],
    tg: Option<&Target>,
    kind: &str,
) -> String {
    let checked = if tg.is_none_or(|t| t.drill_enabled) {
        " checked"
    } else {
        ""
    };
    let server = tg
        .and_then(|t| t.drill_server_id)
        .map_or_else(String::new, |s| s.to_string());
    let ltr = "dir=\"ltr\"";
    [
        format!(
            "<p><label><input type=\"checkbox\" name=\"drill_enabled\" value=\"1\"{checked}> {}</label></p>",
            esc(&t(l, "backups.field.drill_enabled"))
        ),
        field(
            l,
            "backups.field.drill_days",
            "drill_every_days",
            "number",
            &tg.map_or(7, |t| t.drill_every_days).to_string(),
            "min=\"1\" max=\"90\"",
        ),
        labelled(l, "backups.field.drill_server", &select("drill_server", drill_srv, &server)),
        field(
            l,
            "backups.field.drill_image",
            "drill_image",
            "text",
            // An older MySQL target holds the column default, which the worker replaces.
            tg.map(|t| t.drill_image.as_str())
                .filter(|i| kind != "mysql" || !i.starts_with("postgres:"))
                .unwrap_or(drill_image_of(kind)),
            &format!("maxlength=\"200\" {ltr}"),
        ),
        field(
            l,
            "backups.field.drill_table",
            "drill_table",
            "text",
            tg.and_then(|t| t.drill_table.as_deref()).unwrap_or(""),
            &format!("maxlength=\"127\" {ltr}"),
        ),
    ]
    .concat()
}

/// Step one asks for the type with a plain GET form, step two draws the fields of that
/// type. Both steps work without scripts.
fn target_form(
    l: Locale,
    csrf: &str,
    apps: &[qalaa_core::apps::AppRecord],
    servers: &[store::ServerRecord],
    kind: &str,
) -> String {
    let app_opts: Vec<(String, String)> = apps
        .iter()
        .map(|a| (a.id.to_string(), a.name.clone()))
        .collect();
    let srv_opts: Vec<(String, String)> = servers
        .iter()
        .map(|s| (s.id.to_string(), s.name.clone()))
        .collect();
    let mut drill_srv = vec![(String::new(), t(l, "backups.field.same_server"))];
    drill_srv.extend(srv_opts.iter().cloned());
    let kinds: Vec<(String, String)> = KINDS
        .iter()
        .map(|k| ((*k).to_owned(), t(l, &format!("backups.kind.{k}"))))
        .collect();
    let chooser = format!(
        "<form method=\"get\" action=\"/backups#add-target\">{}{}</form>",
        labelled(l, "backups.field.kind", &select("kind", &kinds, kind)),
        submit_quiet(l, "backups.kind.choose"),
    );
    let target = fieldset(
        l,
        "backups.legend.target",
        &[
            labelled(l, "backups.field.app", &select("app", &app_opts, "")),
            labelled(l, "backups.field.server", &select("server", &srv_opts, "")),
            field(
                l,
                "backups.field.name",
                "name",
                "text",
                "",
                "required maxlength=\"100\"",
            ),
            format!(
                "{}<p>{}: <strong>{}</strong></p>",
                hidden("kind", kind),
                esc(&t(l, "backups.field.kind")),
                esc(&t(l, &format!("backups.kind.{kind}"))),
            ),
            source_fields(l, kind),
        ]
        .concat(),
    );
    let schedule = fieldset(l, "backups.legend.schedule", &schedule_fields(l, None));
    let drill = fieldset(
        l,
        "backups.legend.drill",
        &drill_fields(l, &drill_srv, None, kind),
    );
    let inner = format!("{target}{schedule}{drill}{}", submit(l, "backups.add"));
    anchored(
        "add-target",
        &format!(
            "<h2>{}</h2><p>{}</p>{chooser}{}",
            esc(&t(l, "backups.add")),
            esc(&t(l, "backups.add.hint")),
            form_l(l, "/backups/targets", csrf, &inner)
        ),
    )
}
async fn view_for<'a>(st: &'a AppState, cx: &'a Ctx, action: Action) -> Result<View<'a>, Response> {
    let a = authorize(st, cx, action, "backups").await?;
    Ok(View {
        actor: a,
        st,
        cx,
        can_manage: policy::allowed(a.info.role, Action::ManageBackups),
        can_download: policy::allowed(a.info.role, Action::DownloadBackups),
        can_restore: policy::allowed(a.info.role, Action::RestoreBackups),
        kind: KINDS[0],
        before: None,
    })
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    match view_for(&st, &cx, Action::ViewBackups).await {
        Ok(mut v) => {
            v.kind = known_kind(q.get("kind").map_or("", String::as_str));
            v.before = q.get("before").and_then(|b| b.parse().ok());
            render(&v, StatusCode::OK, None).await
        }
        Err(r) => r,
    }
}

// ---- targets ---------------------------------------------------------------

#[derive(Deserialize)]
pub struct TargetForm {
    app: Uuid,
    server: Uuid,
    name: String,
    kind: String,
    #[serde(default)]
    container: String,
    #[serde(default)]
    db_name: String,
    #[serde(default)]
    db_user: String,
    #[serde(default)]
    password_env: String,
    #[serde(default)]
    volume: String,
    #[serde(default)]
    pause_app: Option<String>,
    frequency: String,
    #[serde(default)]
    hour: String,
    #[serde(default)]
    minute: String,
    retention: String,
    #[serde(default)]
    drill_enabled: Option<String>,
    #[serde(default)]
    drill_every_days: String,
    #[serde(default)]
    drill_server: String,
    #[serde(default)]
    drill_image: String,
    #[serde(default)]
    drill_table: String,
}

pub async fn add_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<TargetForm>,
) -> Response {
    let mut v = match view_for(&st, &cx, Action::ManageBackups).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    v.kind = known_kind(&f.kind);
    let drill_server = match f.drill_server.trim() {
        "" => None,
        s => match s.parse::<Uuid>() {
            Ok(id) => Some(id),
            Err(_) => {
                return render(
                    &v,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Some("backups.invalid.drill"),
                )
                .await;
            }
        },
    };
    let image_default = drill_image_of(&f.kind);
    let input = TargetInput {
        app_id: f.app,
        server_id: f.server,
        name: f.name,
        kind: f.kind,
        container: f.container,
        db_name: f.db_name,
        db_user: f.db_user,
        password_env: f.password_env,
        volume: f.volume,
        pause_app: f.pause_app.is_some(),
        frequency: f.frequency,
        hour: f.hour,
        minute: f.minute,
        retention: f.retention,
        drill_enabled: f.drill_enabled.is_some(),
        drill_every_days: if f.drill_every_days.trim().is_empty() {
            "7".into()
        } else {
            f.drill_every_days
        },
        drill_server_id: drill_server,
        drill_image: if f.drill_image.trim().is_empty() {
            image_default.into()
        } else {
            f.drill_image
        },
        drill_table: f.drill_table,
    };
    let new = match validate_target(&input) {
        Ok(n) => n,
        Err(k) => return render(&v, StatusCode::UNPROCESSABLE_ENTITY, Some(k)).await,
    };
    // The app and the servers must exist: a stale form must not become a 500.
    let known = tokio::try_join!(
        qalaa_core::apps::get_app(&st.pool, input.app_id),
        store::get_server(&st.pool, input.server_id),
    );
    match known {
        Ok((Some(_), Some(_))) => {}
        Ok(_) => {
            return render(
                &v,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("backups.invalid.reference"),
            )
            .await;
        }
        Err(e) => {
            tracing::error!("add backup target: {e}");
            return internal(cx.locale);
        }
    }
    match backups::create_target(&st.pool, &new, now_secs()).await {
        Ok(true) => {
            audit(
                &st,
                who(v.actor),
                actions::BACKUP_TARGET_ADD,
                &format!("backup-target:{}", new.id),
                Outcome::Success,
                serde_json::json!({
                    "app": input.app_id, "server": input.server_id, "kind": new.kind.as_str(),
                    "retention": new.retention, "pause_app": input.pause_app,
                }),
            )
            .await;
            st.backup_wake.notify_one();
            redirect("/backups")
        }
        Ok(false) => render(&v, StatusCode::CONFLICT, Some("backups.invalid.duplicate")).await,
        Err(e) => {
            tracing::error!("add backup target: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn remove_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("backup-target:{id}");
    let a = match authorize(&st, &cx, Action::ManageBackups, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let target = match backups::get_target(&st.pool, id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("backup target not read: {e}");
            return internal(cx.locale);
        }
    };
    let Some(target) = target else {
        return not_found(cx.locale);
    };
    if let Some(r) = confirm::ask(
        &cx,
        "backups.remove",
        &target.name,
        "confirm.backup_target",
        "/backups",
        &[],
    ) {
        return r;
    }
    match backups::delete_target(&st.pool, id).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::BACKUP_TARGET_REMOVE,
                &resource,
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/backups")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("remove backup target: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn run_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    queue(st, cx, id, false).await
}

pub async fn drill_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    queue(st, cx, id, true).await
}

async fn queue(st: AppState, cx: Ctx, id: Uuid, drill: bool) -> Response {
    let resource = format!("backup-target:{id}");
    let a = match authorize(&st, &cx, Action::ManageBackups, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match backups::get_target(&st.pool, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("queue backup job: {e}");
            return internal(cx.locale);
        }
    };
    let by = a.info.user_id;
    let queued = if drill {
        backups::enqueue_drill_now(&st.pool, id, by).await
    } else {
        backups::enqueue_backup_now(&st.pool, id, by).await
    };
    match queued {
        Ok(true) => {
            audit(
                &st,
                who(a),
                if drill {
                    actions::DRILL_RUN
                } else {
                    actions::BACKUP_RUN
                },
                &resource,
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            st.backup_wake.notify_one();
            redirect("/backups")
        }
        Ok(false) => super::deploy::refused(&cx, StatusCode::CONFLICT, "backups.invalid.busy"),
        Err(e) => {
            tracing::error!("queue backup job: {e}");
            internal(cx.locale)
        }
    }
}

// ---- storage ---------------------------------------------------------------

#[derive(Deserialize)]
pub struct StorageForm {
    endpoint: String,
    region: String,
    bucket: String,
    #[serde(default)]
    path_style: Option<String>,
    #[serde(default)]
    lock_days: String,
    #[serde(default)]
    access_key: String,
    #[serde(default)]
    secret_key: String,
    #[serde(default)]
    move_ack: Option<String>,
}

fn valid_host_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

/// `https://host[:port]`, nothing else.
fn valid_endpoint(e: &str) -> bool {
    let Some(rest) = e.strip_prefix("https://") else {
        return false;
    };
    match rest.split_once(':') {
        Some((h, p)) => valid_host_part(h) && p.parse::<u16>().is_ok_and(|n| n > 0),
        None => valid_host_part(rest),
    }
}

fn valid_region(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn valid_bucket(s: &str) -> bool {
    (3..=63).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
}

fn valid_key(s: &str) -> bool {
    s.is_empty() || ((8..=256).contains(&s.len()) && s.chars().all(|c| c.is_ascii_graphic()))
}

pub async fn storage_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let v = match view_for(&st, &cx, Action::ViewBackups).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    storage_page(&v, StatusCode::OK, None).await
}

/// Shown while there are backups that a change of endpoint or bucket would leave behind.
fn move_warning(l: Locale, stored: i64) -> String {
    if stored == 0 {
        return String::new();
    }
    format!(
        "<p>{}</p><p><label><input type=\"checkbox\" name=\"move_ack\" value=\"1\"> {}</label></p>",
        esc(&t(l, "backups.storage.move_warning")),
        esc(&t(l, "backups.storage.move_ack")),
    )
}

async fn storage_page(v: &View<'_>, status: StatusCode, error_key: Option<&str>) -> Response {
    let (st, cx, l) = (v.st, v.cx, v.cx.locale);
    let s = match backups::get_storage(&st.pool).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("storage page: {e}");
            return internal(l);
        }
    };
    let stored = match backups::stored_backups(&st.pool).await {
        Ok(n) => n,
        Err(e) => {
            tracing::error!("storage page: {e}");
            return internal(l);
        }
    };
    let mut body = String::new();
    if let Some(k) = error_key {
        body.push_str(&alert(l, k));
    }
    body.push_str(&format!(
        "<p>{}</p><p>{}</p>",
        esc(&t(l, "backups.storage.intro")),
        esc(&t(l, "backups.storage.lock_hint"))
    ));
    if v.can_manage {
        let (ep, region, bucket, path, lock) = s.as_ref().map_or(
            (
                String::new(),
                "us-east-1".to_owned(),
                String::new(),
                true,
                String::new(),
            ),
            |s| {
                (
                    s.endpoint.clone(),
                    s.region.clone(),
                    s.bucket.clone(),
                    s.path_style,
                    s.object_lock_days
                        .map_or_else(String::new, |d| d.to_string()),
                )
            },
        );
        let ltr = "dir=\"ltr\"";
        let inner = [
            field(
                l,
                "backups.storage.endpoint",
                "endpoint",
                "text",
                &ep,
                &format!("required maxlength=\"260\" {ltr}")
            ),
            field(
                l,
                "backups.storage.region",
                "region",
                "text",
                &region,
                &format!("required maxlength=\"32\" {ltr}")
            ),
            field(
                l,
                "backups.storage.bucket",
                "bucket",
                "text",
                &bucket,
                &format!("required maxlength=\"63\" {ltr}")
            ),
            format!(
                "<p><label><input type=\"checkbox\" name=\"path_style\" value=\"1\"{}> {}</label></p>",
                if path { " checked" } else { "" },
                esc(&t(l, "backups.storage.path_style"))
            ),
            field(
                l,
                "backups.storage.lock_days",
                "lock_days",
                "number",
                &lock,
                "min=\"0\" max=\"3650\""
            ),
            field(
                l,
                "backups.storage.access_key",
                "access_key",
                "text",
                "",
                &format!("maxlength=\"256\" autocomplete=\"off\" {ltr}")
            ),
            field(
                l,
                "backups.storage.secret_key",
                "secret_key",
                "password",
                "",
                &format!("maxlength=\"256\" autocomplete=\"new-password\" {ltr}")
            ),
            move_warning(l, stored),
            submit(l, "backups.storage.save"),
        ]
        .concat();
        body.push_str(&format!(
            "<p>{}</p>{}",
            esc(&t(l, "backups.storage.keys_hint")),
            form("/backups/storage", &cx.csrf, &inner)
        ));
    } else if let Some(s) = &s {
        body.push_str(&format!(
            "<p class=\"mono\">{} / {}</p>",
            esc(&s.endpoint),
            esc(&s.bucket)
        ));
    }
    body.push_str("<p><a href=\"/backups\">&larr;</a></p>");
    page(l, status, "backups.storage.title", &nav(cx), &body)
}

pub async fn storage_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<StorageForm>,
) -> Response {
    let v = match view_for(&st, &cx, Action::ManageBackups).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let endpoint = f.endpoint.trim().trim_end_matches('/').to_owned();
    let lock: Option<u32> = match f.lock_days.trim() {
        "" | "0" => None,
        s => match s.parse::<u32>() {
            Ok(d) if (1..=3650).contains(&d) => Some(d),
            _ => {
                return storage_page(
                    &v,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Some("backups.invalid.storage"),
                )
                .await;
            }
        },
    };
    let (access, secret) = (f.access_key.trim(), f.secret_key.trim());
    if !valid_endpoint(&endpoint)
        || !valid_region(f.region.trim())
        || !valid_bucket(f.bucket.trim())
        || !valid_key(access)
        || !valid_key(secret)
    {
        return storage_page(
            &v,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("backups.invalid.storage"),
        )
        .await;
    }
    let moved = match (
        backups::get_storage(&st.pool).await,
        backups::stored_backups(&st.pool).await,
    ) {
        (Ok(old), Ok(n)) => {
            n > 0 && old.is_some_and(|o| o.endpoint != endpoint || o.bucket != f.bucket.trim())
        }
        (Err(e), _) | (_, Err(e)) => {
            tracing::error!("save backup storage: {e}");
            return internal(cx.locale);
        }
    };
    if moved && f.move_ack.is_none() {
        return storage_page(
            &v,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("backups.storage.move_required"),
        )
        .await;
    }
    let new = NewStorage {
        endpoint: &endpoint,
        region: f.region.trim(),
        bucket: f.bucket.trim(),
        path_style: f.path_style.is_some(),
        object_lock_days: lock,
        access_key: access,
        secret_key: secret,
    };
    match backups::save_storage(&st.pool, &st.vault, &new).await {
        Ok(()) => {
            audit(
                &st,
                who(v.actor),
                actions::BACKUP_STORAGE,
                "backup-storage",
                Outcome::Success,
                serde_json::json!({
                    "endpoint": endpoint, "bucket": new.bucket, "region": new.region,
                    "lock_days": lock, "keys_changed": !access.is_empty() || !secret.is_empty(),
                }),
            )
            .await;
            redirect("/backups/storage")
        }
        Err(backups::BackupDbError::KeysRequired) => {
            storage_page(
                &v,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("backups.invalid.keys"),
            )
            .await
        }
        Err(e) => {
            tracing::error!("save backup storage: {e}");
            internal(cx.locale)
        }
    }
}

// ---- download --------------------------------------------------------------

fn file_name(id: Uuid, kind: Kind) -> String {
    let ext = match kind {
        Kind::Postgres => "dump",
        Kind::Mysql => "sql",
        Kind::Volume => "tgz",
    };
    format!("qalaa-backup-{id}.{ext}")
}

/// Streams a decrypted backup. Owner only, audited before the first byte. The checksum of
/// the stored object is verified as the last step: if it fails, the connection is cut
/// instead of ending cleanly, so a client never mistakes a bad file for a whole one.
pub async fn download_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("backup:{id}");
    let a = match authorize(&st, &cx, Action::DownloadBackups, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // The file leaves decrypted: the Owner confirms who they are first.
    let back = format!("/backups/files/{id}/download");
    if let Some(r) = super::terminal::not_just_confirmed(&st, &cx, a, &back).await {
        return r;
    }
    let row = match backups::downloadable(&st.pool, id).await {
        Ok(Some(b)) => b,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("download: {e}");
            return internal(cx.locale);
        }
    };
    let (Ok(size), Some(kind)) = (u64::try_from(row.size_bytes), Kind::parse(&row.kind)) else {
        return not_found(cx.locale);
    };
    let (key, sha) = (row.object_key, row.sha256);
    let store = match backups::load_storage(&st.pool, &st.vault).await {
        Ok(Some(cfg)) => S3Store::connect(&cfg).await,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            tracing::error!("download: {e}");
            return internal(cx.locale);
        }
    };
    let store = match store {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("download: store: {e}");
            return super::deploy::refused(&cx, StatusCode::BAD_GATEWAY, "backups.invalid.store");
        }
    };
    audit(
        &st,
        who(a),
        actions::BACKUP_DOWNLOAD,
        &resource,
        Outcome::Success,
        serde_json::json!({ "target": row.target_id }),
    )
    .await;

    let (out_tx, out_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let vault = st.vault.clone();
    let ctx = backup_context(id);
    tokio::spawn(async move {
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(4);
        let forward = async {
            while let Some(c) = rx.recv().await {
                if out_tx.send(Ok(Bytes::from(c))).await.is_err() {
                    break;
                }
            }
        };
        let (res, ()) = tokio::join!(
            download_decrypted(&store, &key, size, &sha, &vault, &ctx, tx),
            forward
        );
        if let Err(e) = res {
            tracing::error!("download of backup {id} failed: {e}");
            let _ = out_tx
                .send(Err(std::io::Error::other("the backup could not be read")))
                .await;
        }
    });
    let stream = futures_util::stream::unfold(out_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut r = Response::new(Body::from_stream(stream));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) =
        HeaderValue::from_str(&format!("attachment; filename=\"{}\"", file_name(id, kind)))
    {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    r.into_response()
}

// ---- audit export status ---------------------------------------------------

pub async fn audit_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let v = match view_for(&st, &cx, Action::ViewBackups).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let l = cx.locale;
    let loaded = tokio::try_join!(
        backups::get_storage(&st.pool),
        backups::list_exports(&st.pool, 20)
    );
    let (storage, exports) = match loaded {
        Ok(x) => x,
        Err(e) => {
            tracing::error!("audit export page: {e}");
            return internal(l);
        }
    };
    let mut body = format!(
        "<p>{}</p><p>{}</p>",
        esc(&t(l, "backups.audit.intro")),
        esc(&t(l, "backups.audit.immutable"))
    );
    match &storage {
        None => body.push_str(&alert(l, "backups.storage.missing")),
        Some(s) => {
            body.push_str(&format!(
                "<p>{}: {}</p>",
                esc(&t(l, "backups.audit.next")),
                time(&when(s.audit_next_at))
            ));
            if let Some(code) = &s.audit_last_error {
                body.push_str(&format!(
                    "<p role=\"alert\" class=\"err\">{}: {}</p>",
                    esc(&t(l, "backups.audit.last_error")),
                    esc(&t(l, &format!("backups.code.{code}")))
                ));
            }
            if v.can_manage {
                body.push_str(&form(
                    "/backups/audit/run",
                    &cx.csrf,
                    &submit(l, "backups.audit.run_now"),
                ));
            }
        }
    }
    if exports.is_empty() {
        body.push_str(&format!("<p>{}</p>", esc(&t(l, "backups.audit.empty"))));
    } else {
        let rows: String = exports
            .iter()
            .map(|e| {
                format!(
                    "<tr><td>{}</td><td class=\"mono\">{}-{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    time(&when(e.created_at)),
                    e.first_id,
                    e.last_id,
                    e.row_count,
                    esc(&when_opt(e.verified_at)),
                    esc(&when_opt(e.pruned_at)),
                    esc(&e.file_sha256[..16]),
                )
            })
            .collect();
        body.push_str(&format!(
            "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
            esc(&t(l, "backups.col.time")),
            esc(&t(l, "backups.audit.col.ids")),
            esc(&t(l, "backups.audit.col.rows")),
            esc(&t(l, "backups.audit.col.verified")),
            esc(&t(l, "backups.audit.col.pruned")),
            esc(&t(l, "backups.col.sha256")),
        ));
    }
    body.push_str("<p><a href=\"/backups\">&larr;</a></p>");
    page(l, StatusCode::OK, "backups.audit.title", &nav(&cx), &body)
}

pub async fn audit_run_post(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ManageBackups, "audit-export").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    audit(
        &st,
        who(a),
        actions::AUDIT_EXPORT,
        "audit-export",
        Outcome::Success,
        serde_json::json!({ "manual": true }),
    )
    .await;
    let st2 = st.clone();
    tokio::spawn(async move { super::audit_export::run(&st2, true).await });
    redirect("/backups/audit")
}

/// The line and the choice a delete form shows when the app has finished backups. A failed
/// count shows the generic error rather than hiding the warning.
pub(super) async fn lost_backups(pool: &sqlx::PgPool, l: Locale, app: Uuid) -> String {
    match qalaa_core::backups::backup_count(pool, app).await {
        Ok(n) => lost_backups_line(l, n),
        Err(e) => {
            tracing::error!("count backups failed: {e}");
            alert(l, "error.internal")
        }
    }
}

pub(super) fn lost_backups_line(l: Locale, n: i64) -> String {
    if n == 0 {
        return String::new();
    }
    format!(
        "<p role=\"alert\" class=\"err\">{}</p>\
         <p><label><input type=\"checkbox\" name=\"drop_backups\" value=\"yes\"> {}</label></p>",
        esc(&t(l, "backups.delete.lost").replace("{n}", &n.to_string())),
        esc(&t(l, "backups.delete.drop"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form_for(kind: &str) -> String {
        target_form(Locale::En, "tok", &[], &[], kind)
    }

    #[test]
    fn the_postgres_form_has_no_volume_field_and_the_volume_form_no_database_fields() {
        let pg = form_for("postgres");
        assert!(pg.contains("name=\"db_name\"") && pg.contains("name=\"container\""));
        assert!(!pg.contains("name=\"volume\"") && !pg.contains("name=\"pause_app\""));
        assert!(!pg.contains("name=\"password_env\""));
        let vol = form_for("volume");
        assert!(vol.contains("name=\"volume\"") && vol.contains("name=\"pause_app\""));
        for gone in ["db_name", "db_user", "container", "password_env"] {
            assert!(!vol.contains(&format!("name=\"{gone}\"")), "{gone}");
        }
    }

    #[test]
    fn the_form_has_three_fieldsets_and_a_drill_image_per_kind() {
        let pg = form_for("postgres");
        assert_eq!(pg.matches("<fieldset>").count(), 3);
        assert!(pg.contains("<legend>Backup target</legend>"));
        let my = form_for("mysql");
        assert_eq!(my.matches("<fieldset>").count(), 3);
        assert!(my.contains("name=\"password_env\"") && my.contains("value=\"mysql:8.4\""));
        assert!(my.contains("<input type=\"hidden\" name=\"kind\" value=\"mysql\">"));
        assert!(my.contains("method=\"get\"") && my.contains("id=\"add-target\""));
    }

    #[test]
    fn an_unknown_kind_falls_back_to_postgres() {
        assert_eq!(known_kind("volume"), "volume");
        assert_eq!(known_kind("<script>"), "postgres");
    }

    #[test]
    fn endpoints_are_https_host_and_optional_port_only() {
        assert!(valid_endpoint("https://s3.example.org"));
        assert!(valid_endpoint("https://minio.lan:9000"));
        for bad in [
            "http://s3.example.org",
            "https://s3.example.org/path",
            "https://user@host",
            "https://host:0",
            "https://host:99999",
            "https://",
            "https://a b",
            "ftp://x",
        ] {
            assert!(!valid_endpoint(bad), "{bad}");
        }
    }

    #[test]
    fn bucket_region_and_keys_are_checked() {
        assert!(valid_bucket("qalaa-backups"));
        assert!(!valid_bucket("Qalaa"));
        assert!(!valid_bucket("-a-"));
        assert!(!valid_bucket("ab"));
        assert!(valid_region("us-east-1") && !valid_region("US East"));
        assert!(valid_key("") && valid_key(&"k".repeat(20)));
        assert!(!valid_key("short") && !valid_key("has space in it 1234"));
    }

    #[test]
    fn sizes_and_times_read_well() {
        assert_eq!(human_size(10), "10 B");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(when(1_369_353_600), "2013-05-24 00:00");
        assert_eq!(when_opt(None), "-");
    }

    #[test]
    fn every_stored_status_code_and_kind_is_translated() {
        use qalaa_core::i18n::{AR_JSON, EN_JSON, parse};
        let ar = parse(AR_JSON).unwrap();
        let en = parse(EN_JSON).unwrap();
        let mut keys: Vec<String> = qalaa_core::backup::job::CODES
            .iter()
            .map(|c| format!("backups.code.{c}"))
            .collect();
        for s in ["due", "running", "succeeded", "failed"] {
            keys.push(format!("backups.status.{s}"));
        }
        for s in ["due", "running", "passed", "failed"] {
            keys.push(format!("backups.drill.{s}"));
        }
        for s in ["schedule", "manual"] {
            keys.push(format!("backups.trigger.{s}"));
        }
        for s in ["postgres", "mysql", "volume"] {
            keys.push(format!("backups.kind.{s}"));
        }
        for s in ["daily", "hourly"] {
            keys.push(format!("backups.freq.{s}"));
        }
        for s in ["running", "succeeded", "failed"] {
            keys.push(format!("restore.status.{s}"));
        }
        for k in keys {
            assert!(ar.contains_key(&k) && en.contains_key(&k), "missing {k}");
        }
    }
}

#[cfg(test)]
mod lost_backups_tests {
    use super::*;

    #[test]
    fn a_delete_page_states_how_many_backups_go_and_says_nothing_for_none() {
        for l in [Locale::En, Locale::Ar] {
            assert!(lost_backups_line(l, 0).is_empty());
            let line = lost_backups_line(l, 3);
            assert!(line.contains('3') && line.contains("name=\"drop_backups\""));
        }
    }
}
