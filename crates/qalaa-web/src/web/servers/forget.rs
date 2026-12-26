//! "Forget without contacting the server" (issue #326), Owner only: for a server that is
//! gone, whose apps cannot be deleted the normal way. The typed name is the confirmation.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::forget_store::{self, Left};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store::{self, ServerRecord};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::html::{alert, esc, field, form, page, redirect, submit_danger};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct ForgetForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    drop_backups: Option<String>,
}

async fn load(st: &AppState, cx: &Ctx, id: Uuid) -> Result<(ServerRecord, Vec<Left>), Response> {
    let read = async {
        Ok::<_, sqlx::Error>((
            store::get_server(&st.pool, id).await?,
            forget_store::left_behind(&st.pool, id).await?,
        ))
    };
    match read.await {
        Ok((Some(server), left)) => Ok((server, left)),
        Ok((None, _)) => Err(not_found(cx.locale)),
        Err(e) => Err(internal(
            cx.locale,
            format_args!("forget server: not read: {e}"),
        )),
    }
}

fn left_list(l: Locale, left: &[Left]) -> Markup {
    if left.is_empty() {
        return Markup::default();
    }
    let items: Markup = left
        .iter()
        .map(|a| {
            let kind = if a.is_db {
                "servers.forget.database"
            } else if a.is_stack {
                "servers.forget.stack"
            } else {
                "servers.forget.app"
            };
            let more: Markup = a
                .volumes
                .iter()
                .chain(&a.domains)
                .map(|v| html!(" <code dir=\"ltr\">{}</code>", esc(v)))
                .collect::<Markup>();
            html!(
                "<li>{}: <strong class=\"mono\">{}</strong>{more}</li>",
                esc(&t(l, kind)),
                esc(&a.name),
                more = more
            )
        })
        .collect::<Markup>();
    html!("<ul>{items}</ul>", items = items)
}

fn forget_page(
    cx: &Ctx,
    server: &ServerRecord,
    left: &[Left],
    status: StatusCode,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let mut body = error_key.map(|k| alert(l, k)).unwrap_or_default();
    body.push(html!(
        "<p><strong class=\"mono\">{}</strong></p><p role=\"alert\" class=\"err\">{}</p><p>{}</p>{}",
        esc(&server.name),
        esc(&t(l, "servers.forget.warning")),
        esc(&t(l, "servers.forget.left")),
        left_list(l, left),
    ));
    let inner = html!(
        "{}<p><label><input type=\"checkbox\" name=\"drop_backups\" value=\"yes\"> {}</label></p>{}",
        field(
            l,
            "servers.forget.confirm_label",
            "name",
            "text",
            "",
            "required autocomplete=\"off\" dir=\"ltr\""
        ),
        esc(&t(l, "backups.delete.drop")),
        submit_danger(l, "servers.forget.submit"),
    );
    body.push(form(
        &format!("/servers/{}/forget", server.id),
        &cx.csrf,
        &inner,
    ));
    page(l, status, "servers.forget.title", &nav(cx), &body)
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ForgetServers, &format!("server:{id}")).await {
        return r;
    }
    match load(&st, &cx, id).await {
        Ok((server, left)) => forget_page(&cx, &server, &left, StatusCode::OK, None),
        Err(r) => r,
    }
}

pub async fn post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<ForgetForm>,
) -> Response {
    let resource = format!("server:{id}");
    let a = match authorize(&st, &cx, Action::ForgetServers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (server, left) = match load(&st, &cx, id).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if f.name.trim() != server.name {
        return forget_page(
            &cx,
            &server,
            &left,
            StatusCode::BAD_REQUEST,
            Some("servers.forget.wrong_name"),
        );
    }
    let ids: Vec<Uuid> = left.iter().map(|a| a.id).chain([id]).collect();
    // A refused or failed removal leaves the alerts firing.
    let mut ending = match crate::web::monitoring::monitor_worker::retire_all(&st, &ids).await {
        Ok(e) => e,
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("monitoring: alerts of the server not ended: {e}"),
            );
        }
    };
    match forget_store::recovering(&mut ending.tx, id).await {
        Ok(false) => {}
        Ok(true) => {
            return forget_page(
                &cx,
                &server,
                &left,
                StatusCode::CONFLICT,
                Some("servers.forget.recovering"),
            );
        }
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("forget server: recoveries not read: {e}"),
            );
        }
    }
    let keep = f.drop_backups.is_none();
    match forget_store::forget_server(&mut ending.tx, id, keep).await {
        Ok(true) => {}
        Ok(false) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("forget server failed: {e}"));
        }
    }
    if let Err(e) = ending.commit(&st).await {
        return internal(cx.locale, format_args!("forget server not committed: {e}"));
    }
    let apps: Vec<&str> = left.iter().map(|a| a.name.as_str()).collect();
    let volumes: Vec<&String> = left.iter().flat_map(|a| &a.volumes).collect();
    audit(
        &st,
        who(a),
        actions::SERVER_FORGET,
        &resource,
        Outcome::Success,
        serde_json::json!({
            "name": server.name, "apps": apps, "volumes": volumes,
            "backup_records_dropped": !keep,
        }),
    )
    .await;
    redirect("/")
}
