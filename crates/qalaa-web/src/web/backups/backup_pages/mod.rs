//! Backup pages: storage settings, targets, the list of backups and drills, "back up
//! now", "restore drill now", and the Owner-only decrypted download. Owner and Admin
//! write, Viewer reads. Every form carries the CSRF token (the middleware checks it) and
//! every change is audited without any secret in the record.

mod rules;
mod view;

use crate::html;
use crate::web::markup::Markup;
use rules::*;
pub(in crate::web) use view::drill_fields;
pub(in crate::web) use view::human_size;
pub(in crate::web) use view::lost_backups_line;
pub(in crate::web) use view::schedule_fields;
pub(in crate::web) use view::when;
pub(in crate::web) use view::when_opt;
use view::*;

use std::collections::HashMap;

use axum::Form;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::backup::records::{
    self as backups, BackupRow, DrillRow, KeptBackup, NewStorage, Target, TargetInput,
    backup_context, validate_target,
};
use qalaa_core::backup::schedule::Frequency;
use qalaa_core::backup::sigv4::iso_date;
use qalaa_core::backup::spec::Kind;
use qalaa_core::backup::store::download_decrypted;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store;
use serde::Deserialize;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::web::actions;
use crate::web::backups::s3::S3Store;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::confirm;
use crate::web::ctx::Ctx;
use crate::web::html::{
    alert, anchored, empty_section, esc, field, fieldset, form, form_l, hidden, latest_note, named,
    page, redirect, submit, submit_danger, submit_quiet, time,
};
use crate::web::state::AppState;
use qalaa_core::clock::now_secs;

const LIST_BACKUPS: i64 = 30;
const LIST_DRILLS: i64 = 20;

// ---- main page -------------------------------------------------------------

struct View<'a> {
    actor: &'a crate::web::ctx::Authed,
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

#[expect(clippy::too_many_lines, reason = "one page, built top to bottom")]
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
            return internal(l, format_args!("backups page: {e}"));
        }
    };
    let mut body = Markup::default();
    if let Some(k) = error_key {
        body.push(alert(l, k));
    }
    body.push(html!("<p>{}</p>", esc(&t(l, "backups.intro"))));
    body.push(&match &storage {
        Some(s) => html!(
            "<p>{}: <span class=\"mono\">{} / {}</span> <a href=\"/backups/storage\">{}</a></p>",
            esc(&t(l, "backups.storage.title")),
            esc(&s.endpoint),
            esc(&s.bucket),
            esc(&t(l, "backups.storage.edit")),
        ),
        None => html!(
            "{} <a href=\"/backups/storage\">{}</a>",
            alert(l, "backups.storage.missing"),
            esc(&t(l, "backups.storage.edit")),
        ),
    });
    body.push(html!(
        "<p><a href=\"/backups/audit\">{}</a></p>",
        esc(&t(l, "backups.audit.title"))
    ));

    body.push(html!("<h2>{}</h2>", esc(&t(l, "backups.targets"))));
    if targets.is_empty() {
        body.push(empty_section(
            l,
            v.can_manage,
            "backups.targets.empty_title",
            "backups.targets.empty",
            "#add-target",
            "backups.add",
        ));
    } else {
        let rows: Markup = targets
            .iter()
            .map(|tg| {
                let times = last.get(&tg.id).copied().unwrap_or((None, None));
                let actions = if v.can_manage {
                    let row = format!("{} {}", tg.app_name, tg.name);
                    let one = |path: &str, button: Markup| {
                        form(&format!("/backups/targets/{}/{path}", tg.id), &cx.csrf, &button)
                    };
                    html!(
                        "{}{}{}{}{}",
                        named(
                            html!(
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
                    Markup::default()
                };
                html!(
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
                    esc(&when_opt(times.1)), actions = actions,
                )
            })
            .collect::<Markup>();
        body.push(html!(
            "<table id=\"backup-targets\"><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>",
            esc(&t(l, "backups.col.app")),
            esc(&t(l, "backups.col.name")),
            esc(&t(l, "backups.col.kind")),
            esc(&t(l, "backups.col.schedule")),
            esc(&t(l, "backups.col.retention")),
            esc(&t(l, "backups.col.last_backup")),
            esc(&t(l, "backups.col.last_drill")), rows = rows,
        ));
    }
    if v.can_manage {
        body.push(target_form(l, &cx.csrf, &apps, &servers, v.kind));
    }

    body.push(html!("<h2>{}</h2>", esc(&t(l, "backups.list"))));
    let restorable: Vec<Uuid> = targets.iter().map(|tg| tg.id).collect();
    let to_targets = v.can_manage && !targets.is_empty();
    body.push(backups_table(v, &recent, &restorable, to_targets));
    if let Some(last) = recent.last()
        && i64::try_from(recent.len()).is_ok_and(|n| n == LIST_BACKUPS)
    {
        body.push(html!(
            "<p><a href=\"/backups?before={}\">{}</a></p>",
            last.id,
            esc(&t(l, "list.older"))
        ));
    }
    if v.can_download {
        match backups::list_kept(&st.pool).await {
            Ok(kept) => body.push(kept_table(l, &kept)),
            Err(e) => {
                return internal(l, format_args!("backups page: {e}"));
            }
        }
    }
    body.push(html!("<h2>{}</h2>", esc(&t(l, "backups.drills"))));
    body.push(drills_table(l, &drills, to_targets));
    body.push(latest_note(l, drills.len(), LIST_DRILLS));
    page(l, status, "backups.title", &nav(cx), &body)
}

/// The three kinds a target can have, in the order the type list shows them.
const KINDS: [&str; 3] = ["postgres", "mysql", "volume"];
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
            return internal(cx.locale, format_args!("add backup target: {e}"));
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
            st.wake.backup.notify_one();
            redirect("/backups")
        }
        Ok(false) => render(&v, StatusCode::CONFLICT, Some("backups.invalid.duplicate")).await,
        Err(e) => internal(cx.locale, format_args!("add backup target: {e}")),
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
            return internal(cx.locale, format_args!("backup target not read: {e}"));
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
        Err(e) => internal(cx.locale, format_args!("remove backup target: {e}")),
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
            return internal(cx.locale, format_args!("queue backup job: {e}"));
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
            st.wake.backup.notify_one();
            redirect("/backups")
        }
        Ok(false) => {
            crate::web::deploys::deploy::refused(&cx, StatusCode::CONFLICT, "backups.invalid.busy")
        }
        Err(e) => internal(cx.locale, format_args!("queue backup job: {e}")),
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

pub async fn storage_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let v = match view_for(&st, &cx, Action::ViewBackups).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    storage_page(&v, StatusCode::OK, None).await
}

#[expect(clippy::too_many_lines, reason = "one page, built top to bottom")]
async fn storage_page(v: &View<'_>, status: StatusCode, error_key: Option<&str>) -> Response {
    let (st, cx, l) = (v.st, v.cx, v.cx.locale);
    let s = match backups::get_storage(&st.pool).await {
        Ok(s) => s,
        Err(e) => {
            return internal(l, format_args!("storage page: {e}"));
        }
    };
    let stored = match backups::stored_backups(&st.pool).await {
        Ok(n) => n,
        Err(e) => {
            return internal(l, format_args!("storage page: {e}"));
        }
    };
    let mut body = Markup::default();
    if let Some(k) = error_key {
        body.push(alert(l, k));
    }
    body.push(html!(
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
                html!("required maxlength=\"260\" {ltr}", ltr = ltr)
            ),
            field(
                l,
                "backups.storage.region",
                "region",
                "text",
                &region,
                html!("required maxlength=\"32\" {ltr}", ltr = ltr)
            ),
            field(
                l,
                "backups.storage.bucket",
                "bucket",
                "text",
                &bucket,
                html!("required maxlength=\"63\" {ltr}", ltr = ltr)
            ),
            html!(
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
                html!("maxlength=\"256\" autocomplete=\"off\" {ltr}", ltr = ltr)
            ),
            field(
                l,
                "backups.storage.secret_key",
                "secret_key",
                "password",
                "",
                html!("maxlength=\"256\" autocomplete=\"new-password\" {ltr}", ltr = ltr)
            ),
            move_warning(l, stored),
            submit(l, "backups.storage.save"),
        ]
        .into_iter()
        .collect::<Markup>();
        body.push(html!(
            "<p>{}</p>{}",
            esc(&t(l, "backups.storage.keys_hint")),
            form("/backups/storage", &cx.csrf, &inner)
        ));
    } else if let Some(s) = &s {
        body.push(html!(
            "<p class=\"mono\">{} / {}</p>",
            esc(&s.endpoint),
            esc(&s.bucket)
        ));
    }
    body.push("<p><a href=\"/backups\">&larr;</a></p>");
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
            return internal(cx.locale, format_args!("save backup storage: {e}"));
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
        Err(e) => internal(cx.locale, format_args!("save backup storage: {e}")),
    }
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
    if let Some(r) = crate::web::servers::terminal::not_just_confirmed(&st, &cx, a, &back).await {
        return r;
    }
    let row = match backups::downloadable(&st.pool, id).await {
        Ok(Some(b)) => b,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("download: {e}"));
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
            return internal(cx.locale, format_args!("download: {e}"));
        }
    };
    let store = match store {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("download: store: {e}");
            return crate::web::deploys::deploy::refused(
                &cx,
                StatusCode::BAD_GATEWAY,
                "backups.invalid.store",
            );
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
            return internal(l, format_args!("audit export page: {e}"));
        }
    };
    let mut body = html!(
        "<p>{}</p><p>{}</p>",
        esc(&t(l, "backups.audit.intro")),
        esc(&t(l, "backups.audit.immutable"))
    );
    match &storage {
        None => body.push(alert(l, "backups.storage.missing")),
        Some(s) => {
            body.push(html!(
                "<p>{}: {}</p>",
                esc(&t(l, "backups.audit.next")),
                time(&when(s.audit_next_at))
            ));
            if let Some(code) = &s.audit_last_error {
                body.push(html!(
                    "<p role=\"alert\" class=\"err\">{}: {}</p>",
                    esc(&t(l, "backups.audit.last_error")),
                    esc(&t(l, &format!("backups.code.{code}")))
                ));
            }
            if v.can_manage {
                body.push(form(
                    "/backups/audit/run",
                    &cx.csrf,
                    &submit(l, "backups.audit.run_now"),
                ));
            }
        }
    }
    if exports.is_empty() {
        body.push(html!("<p>{}</p>", esc(&t(l, "backups.audit.empty"))));
    } else {
        let rows: Markup = exports
            .iter()
            .map(|e| {
                html!(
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
            .collect::<Markup>();
        body.push(html!(
            "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
            esc(&t(l, "backups.col.time")),
            esc(&t(l, "backups.audit.col.ids")),
            esc(&t(l, "backups.audit.col.rows")),
            esc(&t(l, "backups.audit.col.verified")),
            esc(&t(l, "backups.audit.col.pruned")),
            esc(&t(l, "backups.col.sha256")), rows = rows,
        ));
    }
    body.push("<p><a href=\"/backups\">&larr;</a></p>");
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
    st.tasks.clone().job("audit export", async move {
        crate::web::backups::audit_export::run(&st2, true).await
    });
    redirect("/backups/audit")
}

/// The line and the choice a delete form shows when the app has finished backups. A failed
/// count shows the generic error rather than hiding the warning.
pub(in crate::web) async fn lost_backups(pool: &sqlx::PgPool, l: Locale, app: Uuid) -> Markup {
    match qalaa_core::backup::records::backup_count(pool, app).await {
        Ok(n) => lost_backups_line(l, n),
        Err(e) => {
            tracing::error!("count backups failed: {e}");
            alert(l, "error.internal")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form_for(kind: &str) -> Markup {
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
