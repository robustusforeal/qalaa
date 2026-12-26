//! Named volumes of an app, and deleting the app. Owner and Admin change them; everyone with
//! access to the app sees them with their size. A change applies from the next deploy:
//! every deploy and every rollback mounts the same volumes, so the data outlives the
//! container. Deleting the app keeps the data unless the operator asks for it to go.

use crate::html;
use crate::web::markup::Markup;
use std::collections::HashMap;
use std::time::Duration;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord, DeployStatus};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::previews;
use qalaa_core::proxy::store as proxy_store;
use qalaa_core::runtime::Runtime;
use qalaa_core::store;
use qalaa_core::volumes::store::{self as volumes_store, AddOutcome, VolumeRow};
use qalaa_core::volumes::{parse_mount_path, parse_volume_name};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::backups::backup_pages::lost_backups;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{
    alert, app_done, esc, field, field_err, form, hidden, page, redirect, submit, submit_danger,
};
use crate::web::state::AppState;
use qalaa_core::backup::records::keep_records;

/// How long the app page waits for the sizes before showing "unknown".
const SIZE_WAIT: Duration = Duration::from_secs(5);

#[derive(Deserialize, Default)]
pub struct AddForm {
    name: String,
    path: String,
}

#[derive(Deserialize)]
pub struct RemoveForm {
    name: String,
}

#[derive(Deserialize)]
pub struct DeleteForm {
    confirm: String,
    #[serde(default)]
    delete_data: Option<String>,
    #[serde(default)]
    drop_backups: Option<String>,
}

fn rows_html(
    l: Locale,
    app: &AppRecord,
    rows: &[VolumeRow],
    sizes: Option<&HashMap<String, String>>,
    can_manage: bool,
    csrf: &str,
) -> Markup {
    let unknown = esc(&t(l, "volumes.size.unknown"));
    let body: Markup = rows
        .iter()
        .map(|v| {
            let size = sizes
                .and_then(|m| m.get(&v.volume))
                .map_or_else(|| unknown.clone(), |s| esc(s));
            let action = if can_manage {
                form(
                    &format!("/apps/{}/volumes/remove", app.id),
                    csrf,
                    &(hidden("name", &v.name) + &submit(l, "volumes.remove")),
                )
            } else {
                Markup::default()
            };
            html!(
                "<tr><td class=\"mono\" dir=\"ltr\">{}</td><td class=\"mono\" dir=\"ltr\">{}</td>\
                 <td class=\"mono\" dir=\"ltr\">{}</td><td class=\"mono\" dir=\"ltr\">{size}</td><td>{action}</td></tr>",
                esc(&v.name),
                esc(&v.path),
                esc(&v.volume), size = size, action = action,
            )
        })
        .collect::<Markup>();
    html!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th>\
         <th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{body}</tbody></table>",
        esc(&t(l, "volumes.col.name")),
        esc(&t(l, "volumes.col.path")),
        esc(&t(l, "volumes.col.volume")),
        esc(&t(l, "volumes.col.size")),
        body = body,
    )
}

fn add_form(l: Locale, app: Uuid, csrf: &str, v: &AddForm, error: Option<&str>) -> Markup {
    let path_err = error.filter(|k| k.contains("path") || k.ends_with("taken"));
    let name_err = error.filter(|k| k.ends_with("name") || k.ends_with("taken"));
    let inner = html!(
        "{}{}{}",
        field_err(
            l,
            "volumes.add.name",
            "name",
            "text",
            &v.name,
            "required maxlength=\"30\" dir=\"ltr\" spellcheck=\"false\" autocomplete=\"off\"",
            name_err
        ),
        field_err(
            l,
            "volumes.add.path",
            "path",
            "text",
            &v.path,
            "required maxlength=\"200\" dir=\"ltr\" spellcheck=\"false\" autocomplete=\"off\"",
            path_err
        ),
        submit(l, "volumes.add.submit"),
    );
    form(&format!("/apps/{app}/volumes"), csrf, &inner)
}

/// A refused new volume: the reason and the form again with what was typed.
fn refused_add(cx: &Ctx, status: StatusCode, app: Uuid, v: &AddForm, key: &str) -> Response {
    let l = cx.locale;
    let form = add_form(l, app, &cx.csrf, v, Some(key));
    let body = html!("{}{form}", alert(l, key), form = form);
    page(l, status, "error.title", &nav(cx), &body)
}

/// The sizes from the app's server, or None when it does not answer in time.
async fn sizes_of(st: &AppState, app: &AppRecord) -> Option<HashMap<String, String>> {
    let server = match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return None,
        Err(e) => {
            tracing::warn!("volume sizes: server lookup failed: {e}");
            return None;
        }
    };
    match tokio::time::timeout(SIZE_WAIT, st.docker(&server).volume_sizes()).await {
        Ok(Ok(m)) => Some(m),
        Ok(Err(e)) => {
            tracing::warn!("volume sizes of app {} unavailable: {e}", app.id);
            None
        }
        Err(_) => {
            tracing::warn!("volume sizes of app {} timed out", app.id);
            None
        }
    }
}

pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, can_manage: bool) -> Markup {
    let l = cx.locale;
    let title = esc(&t(l, "volumes.title"));
    let rows = match volumes_store::list(&st.pool, app.id).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("volumes of app {} unavailable: {e}", app.id);
            return html!(
                "<h2>{title}</h2>{}",
                alert(l, "error.internal"),
                title = title
            );
        }
    };
    let table = if rows.is_empty() {
        html!("<p>{}</p>", esc(&t(l, "volumes.none")))
    } else {
        let sizes = sizes_of(st, app).await;
        rows_html(l, app, &rows, sizes.as_ref(), can_manage, &cx.csrf)
    };
    let manage = if can_manage {
        html!(
            "{}<p><a href=\"/apps/{}/delete\">{}</a></p>",
            add_form(l, app.id, &cx.csrf, &AddForm::default(), None),
            app.id,
            esc(&t(l, "volumes.delete_link")),
        )
    } else {
        Markup::default()
    };
    html!(
        "<h2>{title}</h2><p>{}</p>{table}{manage}",
        esc(&t(l, "volumes.intro")),
        title = title,
        table = table,
        manage = manage,
    )
}

pub async fn add_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<AddForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let name = match parse_volume_name(f.name.trim()) {
        Ok(n) => n,
        Err(k) => return refused_add(&cx, StatusCode::UNPROCESSABLE_ENTITY, id, &f, k),
    };
    let path = match parse_mount_path(f.path.trim()) {
        Ok(p) => p,
        Err(k) => return refused_add(&cx, StatusCode::UNPROCESSABLE_ENTITY, id, &f, k),
    };
    match volumes_store::add(&st.pool, id, &name, &path).await {
        Ok(AddOutcome::Added) => {
            audit(
                &st,
                who(a),
                actions::VOLUME_ADD,
                &resource,
                Outcome::Success,
                serde_json::json!({ "name": name, "path": path }),
            )
            .await;
            app_done(id, "volume_added")
        }
        Ok(AddOutcome::Taken) => {
            refused_add(&cx, StatusCode::CONFLICT, id, &f, "volumes.conflict.taken")
        }
        Ok(AddOutcome::Overlap) => refused_add(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            id,
            &f,
            "volumes.invalid.path_overlap",
        ),
        Ok(AddOutcome::Limit) => {
            refused_add(&cx, StatusCode::CONFLICT, id, &f, "volumes.conflict.limit")
        }
        Ok(AddOutcome::NoApp) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("add volume failed: {e}")),
    }
}

pub async fn remove_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<RemoveForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Ok(name) = parse_volume_name(f.name.trim()) else {
        return refused(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "volumes.invalid.name",
        );
    };
    match volumes_store::remove(&st.pool, id, &name).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::VOLUME_REMOVE,
                &resource,
                Outcome::Success,
                serde_json::json!({ "name": name }),
            )
            .await;
            app_done(id, "volume_removed")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("remove volume failed: {e}")),
    }
}

// ---- delete the app ----------------------------------------------------------

fn delete_page(
    cx: &Ctx,
    app: &AppRecord,
    rows: &[VolumeRow],
    lost: &Markup,
    status: StatusCode,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let mut body = error_key.map(|k| alert(l, k)).unwrap_or_default();
    body.push(html!(
        "<p>{}: <strong class=\"mono\">{}</strong></p><p role=\"alert\" class=\"err\">{}</p>",
        esc(&t(l, "volumes.delete.title")),
        esc(&app.name),
        esc(&t(l, "volumes.delete.warning")),
    ));
    let mut inner = field(
        l,
        "volumes.delete.confirm_label",
        "confirm",
        "text",
        "",
        "required maxlength=\"40\" autocomplete=\"off\" dir=\"ltr\"",
    );
    if rows.is_empty() {
        body.push(html!("<p>{}</p>", esc(&t(l, "volumes.delete.no_data"))));
    } else {
        let list: Markup = rows
            .iter()
            .map(|v| html!("<li class=\"mono\" dir=\"ltr\">{}</li>", esc(&v.volume)))
            .collect::<Markup>();
        body.push(html!(
            "<p>{}</p><ul>{list}</ul>",
            esc(&t(l, "volumes.delete.keep")),
            list = list
        ));
        inner.push(html!(
            "<p><label><input type=\"checkbox\" name=\"delete_data\" value=\"yes\"> {}</label></p>",
            esc(&t(l, "volumes.delete.remove_data"))
        ));
    }
    inner.push(lost);
    inner.push(submit_danger(l, "volumes.delete.submit"));
    body.push(form(&format!("/apps/{}/delete", app.id), &cx.csrf, &inner));
    body.push(html!("<p><a href=\"/apps/{}\">&larr;</a></p>", app.id));
    page(l, status, "apps.title", &nav(cx), &body)
}

async fn load(st: &AppState, cx: &Ctx, id: Uuid) -> Result<(AppRecord, Vec<VolumeRow>), Response> {
    let app = match apps::get_app(&st.pool, id).await {
        Ok(Some(a)) => a,
        Ok(None) => return Err(not_found(cx.locale)),
        Err(e) => {
            return Err(internal(cx.locale, format_args!("get app failed: {e}")));
        }
    };
    // A managed database is deleted from the Databases page, not here.
    match volumes_store::is_database(&st.pool, id).await {
        Ok(false) => {}
        Ok(true) => return Err(not_found(cx.locale)),
        Err(e) => {
            return Err(internal(
                cx.locale,
                format_args!("database check failed: {e}"),
            ));
        }
    }
    if let Some(r) = crate::web::apps::stacks::redirect_stack(st, cx.locale, id).await {
        return Err(r);
    }
    match volumes_store::list(&st.pool, id).await {
        Ok(rows) => Ok((app, rows)),
        Err(e) => Err(internal(
            cx.locale,
            format_args!("list volumes failed: {e}"),
        )),
    }
}

pub async fn delete_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, &format!("app:{id}")).await {
        return r;
    }
    match load(&st, &cx, id).await {
        Ok((app, rows)) => {
            let lost = lost_backups(&st.pool, cx.locale, id).await;
            delete_page(&cx, &app, &rows, &lost, StatusCode::OK, None)
        }
        Err(r) => r,
    }
}

/// A reason the app must not be deleted now, as an i18n key.
async fn blocked(st: &AppState, app: &AppRecord) -> Result<Option<&'static str>, sqlx::Error> {
    let latest = apps::list_deployments(&st.pool, app.id, 1).await?;
    if latest
        .first()
        .is_some_and(|d| matches!(d.status, DeployStatus::Pending | DeployStatus::Running))
    {
        return Ok(Some("volumes.delete.busy"));
    }
    if !proxy_store::list_domains(&st.pool, app.id)
        .await?
        .is_empty()
    {
        return Ok(Some("volumes.delete.has_domains"));
    }
    // A preview is an app of its own: it would keep running, with its copy of the secrets.
    if !previews::list(&st.pool, app.id).await?.is_empty() {
        return Ok(Some("volumes.delete.has_previews"));
    }
    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the checks and refusals of one request, in order"
)]
pub async fn delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<DeleteForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (app, rows) = match load(&st, &cx, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let lost = lost_backups(&st.pool, cx.locale, id).await;
    let page_with = |status, key| delete_page(&cx, &app, &rows, &lost, status, Some(key));
    if f.confirm.trim() != app.name {
        return page_with(StatusCode::UNPROCESSABLE_ENTITY, "volumes.delete.mismatch");
    }
    // Taken before the checks and held to the end, so they stay true while the server is cleaned.
    let _lock = match volumes_store::lock_for_delete(&st.pool, id).await {
        Ok(tx) => tx,
        Err(e) => {
            return internal(cx.locale, format_args!("delete app: lock failed: {e}"));
        }
    };
    match blocked(&st, &app).await {
        Ok(Some(k)) => return page_with(StatusCode::CONFLICT, k),
        Ok(None) => {}
        Err(e) => {
            return internal(cx.locale, format_args!("delete app: checks failed: {e}"));
        }
    }
    let server = match store::get_server(&st.pool, app.server_id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get server failed: {e}"));
        }
    };
    let delete_data = f.delete_data.is_some();
    let names: Vec<&str> = rows.iter().map(|v| v.volume.as_str()).collect();
    let detail = serde_json::json!({
        "name": app.name, "data_deleted": delete_data, "volumes": names,
        "backup_records_dropped": f.drop_backups.is_some(),
    });
    let docker = st.docker(&server);
    if let Err(e) = remove_from_server(&docker, &app, &rows, delete_data).await {
        tracing::error!("app {id} not removed from its server: {e}");
        audit(
            &st,
            who(a),
            actions::APP_DELETE,
            &resource,
            Outcome::Failure,
            detail,
        )
        .await;
        return page_with(StatusCode::BAD_GATEWAY, "volumes.delete.failed");
    }
    // Conditional on the container and on no running deploy: if a deploy started or finished
    // while the server was cleaned, nothing is deleted and the operator retries.
    let mut ending = match crate::web::monitoring::monitor_worker::retire_scoped(&st, id).await {
        Ok(e) => e,
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("monitoring: alerts not ended before a delete: {e}"),
            );
        }
    };
    if f.drop_backups.is_none()
        && let Err(e) = keep_records(&mut *ending.tx, id).await
    {
        return internal(
            cx.locale,
            format_args!("backup records not kept, so the app was not deleted: {e}"),
        );
    }
    match volumes_store::delete_app(&mut *ending.tx, id, app.current_container.as_deref()).await {
        Ok(false) => {
            audit(
                &st,
                who(a),
                actions::APP_DELETE,
                &resource,
                Outcome::Failure,
                detail,
            )
            .await;
            page_with(StatusCode::CONFLICT, "volumes.delete.busy")
        }
        Ok(true) => {
            if let Err(e) = ending.commit(&st).await {
                return internal(cx.locale, format_args!("delete not committed: {e}"));
            }
            audit(
                &st,
                who(a),
                actions::APP_DELETE,
                &resource,
                Outcome::Success,
                detail,
            )
            .await;
            redirect("/apps")
        }
        Err(e) => {
            tracing::error!("delete app row failed: {e}");
            audit(
                &st,
                who(a),
                actions::APP_DELETE,
                &resource,
                Outcome::Failure,
                detail,
            )
            .await;
            internal(cx.locale, "volume action failed")
        }
    }
}

/// Removes the running container, then the volumes only when asked. The container goes
/// first because Docker refuses to delete a volume that is in use.
async fn remove_from_server(
    docker: &qalaa_ssh::SshDocker,
    app: &AppRecord,
    rows: &[VolumeRow],
    delete_data: bool,
) -> Result<(), qalaa_core::runtime::RuntimeError> {
    if let Some(c) = &app.current_container {
        docker.remove(c).await?;
    }
    if delete_data {
        for v in rows {
            docker.volume_remove(&v.volume).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cx() -> Ctx {
        Ctx {
            locale: Locale::En,
            csrf: "tok".into(),
            ip: "203.0.113.9".into(),
            side: Default::default(),
            session: None,
        }
    }

    fn app() -> AppRecord {
        AppRecord {
            id: Uuid::nil(),
            name: "blog".into(),
            server_id: Uuid::nil(),
            server_name: String::new(),
            image_repo: "ghcr.io/a/b".into(),
            pinned_digest: String::new(),
            internal_port: 80,
            health_path: "/".into(),
            env_enc: Vec::new(),
            current_container: None,
        }
    }

    fn row(name: &str) -> VolumeRow {
        VolumeRow {
            name: name.into(),
            path: "/data".into(),
            volume: format!("qalaa-blog-{name}"),
        }
    }

    #[test]
    fn the_table_shows_name_path_volume_and_size_escaped() {
        let mut sizes = HashMap::new();
        sizes.insert("qalaa-blog-data".to_owned(), "1.2MB".to_owned());
        let html = rows_html(
            Locale::En,
            &app(),
            &[row("data")],
            Some(&sizes),
            true,
            "tok",
        );
        assert!(html.contains("qalaa-blog-data") && html.contains("/data"));
        assert!(html.contains("1.2MB"));
        assert!(html.contains("/apps/00000000-0000-0000-0000-000000000000/volumes/remove"));
        let viewer = rows_html(Locale::En, &app(), &[row("data")], None, false, "tok");
        assert!(!viewer.contains("<form"));
        assert!(viewer.contains(&*esc(&t(Locale::En, "volumes.size.unknown"))));
    }

    #[test]
    fn a_hostile_value_is_escaped() {
        let mut v = row("data");
        v.path = "/a<script>".into();
        let html = rows_html(Locale::En, &app(), &[v], None, false, "tok");
        assert!(!html.contains("<script>"));
    }

    async fn delete_html(rows: &[VolumeRow]) -> String {
        let r = delete_page(
            &cx(),
            &app(),
            rows,
            &Markup::trusted(""),
            StatusCode::OK,
            None,
        );
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn the_delete_page_keeps_data_by_default_and_names_the_volumes() {
        let with = delete_html(&[row("data")]).await;
        assert!(with.contains("name=\"delete_data\""));
        assert!(!with.contains("checked"));
        assert!(with.contains("qalaa-blog-data"));
        let without = delete_html(&[]).await;
        assert!(!without.contains("delete_data"));
    }
}
