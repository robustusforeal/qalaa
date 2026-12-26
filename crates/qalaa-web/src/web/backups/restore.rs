//! One-click restore of a stored backup into the live database. Owner only, with a recent
//! re-authentication (the terminal's), the app name typed to confirm, and a fresh safety
//! backup of the current data that must succeed first. The restore runs in the background
//! and the status page refreshes itself with the `Refresh` header, so no script is needed.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::backup::job::{self, Failed, StoredBackup};
use qalaa_core::backup::records::{self as backups, BackupDone, BackupRow, Target, backup_context};
use qalaa_core::backup::spec::{Kind, RestoreSpec};
use qalaa_core::i18n::t;
use qalaa_core::store;
use qalaa_core::terminal::{self, Deny};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::backups::backup_pages::{human_size, when, when_opt};
use crate::web::backups::backup_worker::{backup_once, prepare, server_of};
use crate::web::common::{audit, authorize, forbidden, internal, nav, not_found, who};
use crate::web::ctx::{Authed, Ctx};
use crate::web::html::{alert, esc, field, form, page, redirect, submit, time};
use crate::web::monitoring::alerts::{self, FailureAlert, Kind as AlertKind};
use crate::web::state::AppState;

/// The typed name must be the app's name, exactly (surrounding spaces aside).
pub(in crate::web) fn name_matches(typed: &str, app: &str) -> bool {
    !app.is_empty() && typed.trim() == app
}

/// Owner, fully signed in and re-authenticated within the window. Otherwise the answer to
/// send instead: 403, or the re-authentication form that comes back to this page.
async fn gate<'a>(st: &AppState, cx: &'a Ctx, id: Uuid) -> Result<&'a Authed, Response> {
    owner_gate(
        st,
        cx,
        &format!("backup:{id}"),
        &format!("/backups/files/{id}/restore"),
    )
    .await
}

/// The same gate for every restore-like action: the owner, re-authenticated recently, or
/// the answer to send instead. `next` is where the re-authentication form comes back to.
pub(in crate::web) async fn owner_gate<'a>(
    st: &AppState,
    cx: &'a Ctx,
    resource: &str,
    next: &str,
) -> Result<&'a Authed, Response> {
    let a = authorize(st, cx, Action::RestoreBackups, resource).await?;
    match store::reauth_age_secs(&st.pool, &a.id_hash).await {
        Ok(age) => match terminal::guard(a.info.role, age) {
            Ok(()) => Ok(a),
            Err(Deny::NotOwner) => Err(forbidden(cx.locale)),
            Err(Deny::NeedReauth) => Err(crate::web::servers::terminal::reauth_page(
                cx,
                next,
                None,
                StatusCode::OK,
            )),
        },
        Err(e) => Err(internal(
            cx.locale,
            format_args!("re-authentication age not read: {e}"),
        )),
    }
}

/// A succeeded backup of a PostgreSQL or volume target, and that target.
async fn load(st: &AppState, cx: &Ctx, id: Uuid) -> Result<(BackupRow, Target), Response> {
    let row = match backups::get_backup(&st.pool, id).await {
        Ok(Some(b)) if b.status == "succeeded" => b,
        Ok(_) => return Err(not_found(cx.locale)),
        Err(e) => {
            return Err(internal(
                cx.locale,
                format_args!("restore: backup not read: {e}"),
            ));
        }
    };
    let target = match backups::get_target(&st.pool, row.target_id).await {
        Ok(Some(t)) => t,
        Ok(None) => return Err(not_found(cx.locale)),
        Err(e) => {
            return Err(internal(
                cx.locale,
                format_args!("restore: target not read: {e}"),
            ));
        }
    };
    Ok((row, target))
}

fn confirm_page(
    cx: &Ctx,
    row: &BackupRow,
    target: &Target,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let l = cx.locale;
    let mut body = Markup::default();
    if let Some(k) = error {
        body.push(alert(l, k));
    }
    body.push(html!(
        "<p>{}</p><p role=\"alert\" class=\"err\">{}</p><p role=\"alert\" class=\"err\">{}</p>",
        esc(&t(l, "restore.intro")),
        esc(&t(l, "restore.warning")),
        esc(&t(
            l,
            if target.kind == Kind::Volume {
                "restore.warning_volume"
            } else {
                "restore.warning_live"
            }
        )),
    ));
    if target.kind == Kind::Mysql {
        body.push(alert(l, "restore.warning_mysql"));
    }
    let (what_key, what) = if target.kind == Kind::Volume {
        ("restore.volume", target.volume.clone())
    } else {
        ("restore.database", target.db_name.clone())
    };
    let facts = [
        ("restore.app", esc(&target.app_name)),
        (what_key, esc(&what)),
        ("restore.backup_time", time(&when(row.created_at))),
        (
            "restore.size",
            esc(&row.size_bytes.map_or_else(|| "-".to_owned(), human_size)),
        ),
    ];
    for (key, value) in facts {
        body.push(html!(
            "<p>{}: <strong class=\"mono\">{}</strong></p>",
            esc(&t(l, key)),
            value
        ));
    }
    let inner = field(
        l,
        "restore.confirm_label",
        "confirm",
        "text",
        "",
        "required maxlength=\"100\" autocomplete=\"off\" dir=\"ltr\"",
    ) + &submit(l, "restore.submit");
    body.push(form(
        &format!("/backups/files/{}/restore", row.id),
        &cx.csrf,
        &inner,
    ));
    body.push("<p><a href=\"/backups\">&larr;</a></p>");
    page(l, status, "restore.title", &nav(cx), &body)
}

pub async fn confirm_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = gate(&st, &cx, id).await {
        return r;
    }
    match load(&st, &cx, id).await {
        Ok((row, target)) => confirm_page(&cx, &row, &target, None, StatusCode::OK),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
pub struct ConfirmForm {
    #[serde(default)]
    confirm: String,
}

pub async fn confirm_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<ConfirmForm>,
) -> Response {
    let a = match gate(&st, &cx, id).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (row, target) = match load(&st, &cx, id).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let resource = format!("backup:{id}");
    if !name_matches(&f.confirm, &target.app_name) {
        audit(
            &st,
            who(a),
            actions::RESTORE_START,
            &resource,
            Outcome::Denied,
            serde_json::json!({ "reason": "name_mismatch" }),
        )
        .await;
        return confirm_page(
            &cx,
            &row,
            &target,
            Some("restore.invalid.name"),
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    }
    match backups::start_restore(&st.pool, target.id, row.id, a.info.user_id).await {
        Ok(Some((restore, safety))) => {
            audit(
                &st,
                who(a),
                actions::RESTORE_START,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "restore": restore, "safety_backup": safety, "target": target.id,
                    "app": target.app_name, "database": target.db_name, "volume": target.volume,
                }),
            )
            .await;
            st.tasks
                .clone()
                .job("restore", run(st.clone(), restore, safety, row, target));
            redirect(&format!("/backups/restores/{restore}"))
        }
        Ok(None) => {
            crate::web::deploys::deploy::refused(&cx, StatusCode::CONFLICT, "restore.invalid.busy")
        }
        Err(e) => internal(cx.locale, format_args!("start restore: {e}")),
    }
}

// ---- the job ---------------------------------------------------------------

#[expect(
    clippy::cognitive_complexity,
    reason = "a linear flow; the logging macros make up much of the score"
)]
async fn run(st: AppState, restore: Uuid, safety: Uuid, backup: BackupRow, target: Target) {
    let outcome = restore_once(&st, safety, &backup, &target).await;
    let recorded = match &outcome {
        Ok(()) => backups::finish_restore(&st.pool, restore, Ok(())).await,
        Err(f) => backups::finish_restore(&st.pool, restore, Err((f.code, &f.detail))).await,
    };
    if !matches!(recorded, Ok(true)) {
        tracing::error!("restore {restore} could not be recorded: {recorded:?}");
    }
    if let Err(f) = &outcome {
        tracing::error!("restore {restore} failed: {}: {}", f.code, f.detail);
        // A failure before the safety backup ran must not leave it holding the target.
        // Harmless when it already finished: only a running row is updated.
        if let Err(e) = backups::finish_backup(&st.pool, safety, Err((f.code, &f.detail))).await {
            tracing::error!("safety backup {safety} not closed: {e}");
        }
    }
    if let Err(f) = &outcome {
        alert_failed(&st, &target, safety, f.code, &f.detail).await;
    }
    audit(
        &st,
        None,
        actions::RESTORE_FINISH,
        &format!("backup-target:{}", target.id),
        if outcome.is_ok() {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        serde_json::json!({
            "restore": restore, "backup": backup.id, "safety_backup": safety,
            "code": outcome.as_ref().err().map(|f| f.code),
        }),
    )
    .await;
}

/// Tells the operator that a restore did not finish: which app may be stopped and which
/// safety backup holds what was there before.
pub(in crate::web) async fn alert_failed(
    st: &AppState,
    target: &Target,
    safety: Uuid,
    code: &str,
    detail: &str,
) {
    // Named only if it can really be restored from.
    let safety = match backups::get_backup(&st.pool, safety).await {
        Ok(Some(b)) if b.status == "succeeded" => b.id.to_string(),
        Ok(_) => "-".to_owned(),
        Err(e) => {
            tracing::error!("safety backup {safety} not read: {e}");
            safety.to_string()
        }
    };
    alerts::spawn_failure(
        st,
        FailureAlert {
            kind: AlertKind::RestoreFailed,
            app_id: target.id,
            app: format!("{} / {}", target.app_name, target.name),
            server: "-".to_owned(),
            digest: safety,
            code: code.to_owned(),
            error: detail.to_owned(),
        },
        Vec::new(),
    );
}

async fn restore_once(
    st: &AppState,
    safety_id: Uuid,
    src: &BackupRow,
    target: &Target,
) -> Result<(), Failed> {
    let refused = |code: &'static str, detail: &str| Failed {
        code,
        detail: detail.to_owned(),
    };
    let (Some(key), Some(size), Some(sha)) = (
        src.object_key.as_deref(),
        src.size_bytes.and_then(|s| u64::try_from(s).ok()),
        src.sha256.as_deref(),
    ) else {
        return Err(refused("invalid_config", "the backup record is incomplete"));
    };
    let (_, _, store) = prepare(st, target.id).await?;
    let server = server_of(st, target.server_id).await?;
    let safety_row = backups::get_backup(&st.pool, safety_id)
        .await
        .map_err(|e| {
            tracing::error!("safety backup {safety_id} not read: {e}");
            refused("invalid_config", "the safety backup could not be read")
        })?
        .ok_or_else(|| refused("invalid_config", "the safety backup record is missing"))?;

    let safety = async {
        let made = backup_once(st, &safety_row).await;
        let recorded = match &made {
            Ok((k, up)) => {
                backups::finish_backup(
                    &st.pool,
                    safety_id,
                    Ok(BackupDone {
                        key: k,
                        size: up.size,
                        sha256: &up.sha256,
                    }),
                )
                .await
            }
            Err(f) => backups::finish_backup(&st.pool, safety_id, Err((f.code, &f.detail))).await,
        };
        made.map(|_| ())?;
        // Taken but not recorded is not a backup anyone can find: refuse to go on.
        if matches!(recorded, Ok(true)) {
            Ok(())
        } else {
            tracing::error!("safety backup {safety_id} not recorded: {recorded:?}");
            Err(refused(
                "upload_failed",
                "the safety backup was not recorded",
            ))
        }
    };
    let ctx = backup_context(src.id);
    job::restore_with_safety(
        &st.docker(&server),
        &store,
        &st.vault,
        safety,
        &StoredBackup {
            key,
            size,
            sha256: sha,
            context: &ctx,
        },
        &RestoreSpec {
            kind: target.kind,
            container: target.container.clone(),
            db_name: target.db_name.clone(),
            db_user: target.db_user.clone(),
            password_env: target.password_env.clone(),
            volume: target.volume.clone(),
            app_container: target.app_container.clone(),
        },
    )
    .await
}

// ---- status ----------------------------------------------------------------

pub async fn status_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewBackups, &format!("restore:{id}")).await {
        return r;
    }
    let l = cx.locale;
    let r = match backups::get_restore(&st.pool, id).await {
        Ok(Some(r)) => r,
        Ok(None) => return not_found(l),
        Err(e) => {
            return internal(l, format_args!("restore status: {e}"));
        }
    };
    let running = r.status == "running";
    let mut body = html!(
        "<p>{}: <strong>{}</strong></p>",
        esc(&t(l, "restore.status")),
        esc(&t(l, &format!("restore.status.{}", r.status))),
    );
    if let Some(c) = &r.error_code {
        body.push(html!(
            "<p role=\"alert\" class=\"err\">{}</p>",
            esc(&t(l, &format!("backups.code.{c}")))
        ));
    }
    if running {
        body.push(html!("<p>{}</p>", esc(&t(l, "restore.running_hint"))));
    }
    body.push(html!(
        "<p>{}: {} / {}</p><p>{}: {}</p><p>{}: {}</p>",
        esc(&t(l, "backups.col.target")),
        esc(&r.app_name),
        esc(&r.target_name),
        esc(&t(l, "restore.started")),
        time(&when(r.created_at)),
        esc(&t(l, "restore.finished")),
        esc(&when_opt(r.finished_at)),
    ));
    body.push(html!(
        "<p><a href=\"/backups/restores/{id}\">{}</a> | <a href=\"/backups\">{}</a></p>",
        esc(&t(l, "restore.refresh")),
        esc(&t(l, "backups.title")),
        id = id,
    ));
    let mut resp = page(l, StatusCode::OK, "restore.title", &nav(&cx), &body);
    if running {
        resp.headers_mut().insert(
            header::HeaderName::from_static("refresh"),
            HeaderValue::from_static("3"),
        );
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_app_name_confirms() {
        assert!(name_matches("shop", "shop"));
        assert!(name_matches("  shop \n", "shop"));
        for wrong in ["", "Shop", "shop2", "sho", "shop shop", "yes"] {
            assert!(!name_matches(wrong, "shop"), "{wrong:?}");
        }
        assert!(!name_matches("", ""));
    }

    #[test]
    fn the_confirm_page_warns_that_live_writes_are_lost() {
        use crate::web::ctx::Ctx;
        use qalaa_core::backup::schedule::{Frequency, Schedule};
        use qalaa_core::i18n::Locale;
        let row = BackupRow {
            id: Uuid::nil(),
            target_id: Uuid::nil(),
            target_name: String::new(),
            app_name: "shop".into(),
            status: "succeeded".into(),
            trigger: "manual".into(),
            object_key: None,
            size_bytes: None,
            sha256: None,
            error_code: None,
            error_detail: None,
            created_at: 0,
            finished_at: None,
        };
        let target = Target {
            id: Uuid::nil(),
            app_id: Uuid::nil(),
            app_name: "shop".into(),
            server_id: Uuid::nil(),
            name: String::new(),
            kind: Kind::Postgres,
            container: String::new(),
            db_name: "db".into(),
            db_user: String::new(),
            password_env: String::new(),
            volume: String::new(),
            pause_app: false,
            app_container: None,
            schedule: Schedule::new(Frequency::Daily, 0, 0).unwrap(),
            retention: 1,
            enabled: true,
            next_run_at: 0,
            drill_enabled: false,
            drill_every_days: 1,
            drill_server_id: None,
            drill_image: String::new(),
            drill_table: None,
            next_drill_at: 0,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for locale in [Locale::En, Locale::Ar] {
            let cx = Ctx {
                locale,
                session: None,
                csrf: "t".into(),
                ip: "203.0.113.9".into(),
                side: Default::default(),
            };
            let resp = confirm_page(&cx, &row, &target, None, StatusCode::OK);
            let bytes = rt
                .block_on(axum::body::to_bytes(resp.into_body(), usize::MAX))
                .unwrap();
            let html = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(html.contains(&*esc(&t(locale, "restore.warning_live"))));
        }
    }
}
