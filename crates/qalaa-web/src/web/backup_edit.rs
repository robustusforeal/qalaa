//! Changing a backup target in place (schedule, retention, drill) and pausing it. The
//! source of a target never changes here, so its history stays what it says it is.

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::backups::{self, Target, TargetInput, validate_target};
use qalaa_core::i18n::t;
use qalaa_core::store;
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::backup_worker::now_secs;
use super::backups::{drill_fields, schedule_fields};
use super::common::{audit, authorize, internal, nav, not_found, who};
use super::ctx::Ctx;
use super::html::{alert, esc, fieldset, form_l, page, redirect, submit};
use super::state::AppState;

#[derive(Deserialize)]
pub struct EditForm {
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

async fn load(st: &AppState, cx: &Ctx, id: Uuid) -> Result<Target, Response> {
    match backups::get_target(&st.pool, id).await {
        Ok(Some(t)) => Ok(t),
        Ok(None) => Err(not_found(cx.locale)),
        Err(e) => {
            tracing::error!("load backup target: {e}");
            Err(internal(cx.locale))
        }
    }
}

async fn edit_page(
    st: &AppState,
    cx: &Ctx,
    tg: &Target,
    status: StatusCode,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let servers = match store::list_server_records(&st.pool).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("edit backup target: {e}");
            return internal(l);
        }
    };
    let mut drill_srv = vec![(String::new(), t(l, "backups.field.same_server"))];
    drill_srv.extend(servers.iter().map(|s| (s.id.to_string(), s.name.clone())));
    let mut inner = fieldset(l, "backups.legend.schedule", &schedule_fields(l, Some(tg)));
    if tg.kind.has_drill() {
        inner.push_str(&fieldset(
            l,
            "backups.legend.drill",
            &drill_fields(l, &drill_srv, Some(tg)),
        ));
    }
    inner.push_str(&submit(l, "backups.edit.save"));
    let body = format!(
        "{}<p><strong>{} / {}</strong></p>{}<p><a href=\"/backups\">&larr;</a></p>",
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        esc(&tg.app_name),
        esc(&tg.name),
        form_l(
            l,
            &format!("/backups/targets/{}/edit", tg.id),
            &cx.csrf,
            &inner
        ),
    );
    page(l, status, "backups.edit.title", &nav(cx), &body)
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("backup-target:{id}");
    if let Err(r) = authorize(&st, &cx, Action::ManageBackups, &resource).await {
        return r;
    }
    match load(&st, &cx, id).await {
        Ok(tg) => edit_page(&st, &cx, &tg, StatusCode::OK, None).await,
        Err(r) => r,
    }
}

pub async fn post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<EditForm>,
) -> Response {
    let resource = format!("backup-target:{id}");
    let a = match authorize(&st, &cx, Action::ManageBackups, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let tg = match load(&st, &cx, id).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let drill_server = match f.drill_server.trim() {
        "" => Ok(None),
        s => s.parse::<Uuid>().map(Some),
    };
    let drills = tg.kind.has_drill();
    let input = TargetInput {
        app_id: tg.app_id,
        server_id: tg.server_id,
        name: tg.name.clone(),
        kind: tg.kind.as_str().to_owned(),
        container: tg.container.clone(),
        db_name: tg.db_name.clone(),
        db_user: tg.db_user.clone(),
        password_env: tg.password_env.clone(),
        volume: tg.volume.clone(),
        pause_app: tg.pause_app,
        frequency: f.frequency,
        hour: f.hour,
        minute: f.minute,
        retention: f.retention,
        // A kind without a drill posts no drill fields: the stored ones stay.
        drill_enabled: drills && f.drill_enabled.is_some(),
        drill_every_days: match f.drill_every_days.trim() {
            "" => tg.drill_every_days.to_string(),
            d => d.to_owned(),
        },
        drill_server_id: if drills {
            drill_server.clone().unwrap_or_default()
        } else {
            tg.drill_server_id
        },
        drill_image: match f.drill_image.trim() {
            "" => tg.drill_image.clone(),
            i => i.to_owned(),
        },
        drill_table: if drills {
            f.drill_table
        } else {
            tg.drill_table.clone().unwrap_or_default()
        },
    };
    let checked = match drill_server {
        Ok(_) => validate_target(&input),
        Err(_) => Err("backups.invalid.drill"),
    };
    let new = match checked {
        Ok(n) => n,
        Err(k) => {
            return edit_page(&st, &cx, &tg, StatusCode::UNPROCESSABLE_ENTITY, Some(k)).await;
        }
    };
    if let Some(server) = new.input.drill_server_id {
        match store::get_server(&st.pool, server).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                let k = Some("backups.invalid.reference");
                return edit_page(&st, &cx, &tg, StatusCode::UNPROCESSABLE_ENTITY, k).await;
            }
            Err(e) => {
                tracing::error!("edit backup target: {e}");
                return internal(cx.locale);
            }
        }
    }
    match backups::update_target(&st.pool, id, &new, now_secs()).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::BACKUP_TARGET_EDIT,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "frequency": new.schedule.frequency.as_str(),
                    "hour": new.schedule.hour, "minute": new.schedule.minute,
                    "retention": new.retention, "drill": new.input.drill_enabled,
                    "drill_every_days": new.drill_every_days,
                }),
            )
            .await;
            st.backup_wake.notify_one();
            redirect("/backups")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("edit backup target: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn pause_post(st: State<AppState>, cx: Extension<Ctx>, id: Path<Uuid>) -> Response {
    enable(st.0, cx.0, id.0, false).await
}

pub async fn resume_post(st: State<AppState>, cx: Extension<Ctx>, id: Path<Uuid>) -> Response {
    enable(st.0, cx.0, id.0, true).await
}

async fn enable(st: AppState, cx: Ctx, id: Uuid, on: bool) -> Response {
    let resource = format!("backup-target:{id}");
    let a = match authorize(&st, &cx, Action::ManageBackups, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let tg = match load(&st, &cx, id).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    // A resumed target waits for its next time instead of running at once.
    let next = tg.schedule.next_after(now_secs());
    match backups::set_enabled(&st.pool, id, on, next).await {
        Ok(true) => {
            let action = if on {
                actions::BACKUP_TARGET_RESUME
            } else {
                actions::BACKUP_TARGET_PAUSE
            };
            audit(
                &st,
                who(a),
                action,
                &resource,
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            st.backup_wake.notify_one();
            redirect("/backups")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("pause or resume backup target: {e}");
            internal(cx.locale)
        }
    }
}
