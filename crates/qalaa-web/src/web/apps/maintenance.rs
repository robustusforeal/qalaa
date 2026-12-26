//! Maintenance mode of an app. While it is on the proxy answers 503 with a maintenance
//! page for every client outside the allowed addresses. Switching it only rewrites the
//! proxy route file, which the proxy hot-reloads, so open connections are not dropped.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::ops_store::{self as app_ops_store, MaintenanceRow};
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::t;
use qalaa_core::proxy::config::{cidr_list_text, parse_cidr_list, parse_maintenance_message};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::domains::domain_pages;
use crate::web::html::{alert, app_done, esc, form, submit, textarea};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct MaintenanceForm {
    /// A checkbox: present ("on") when ticked, absent otherwise.
    #[serde(default)]
    enabled: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    allow: String,
}

/// Input checked into the stored shape (allowed addresses in their canonical form).
fn validate(f: &MaintenanceForm) -> Result<MaintenanceRow, &'static str> {
    Ok(MaintenanceRow {
        on: !f.enabled.is_empty(),
        message: parse_maintenance_message(&f.message)?,
        allow: cidr_list_text(&parse_cidr_list(&f.allow)?),
    })
}

pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, can_manage: bool) -> Markup {
    let l = cx.locale;
    let title = esc(&t(l, "maintenance.title"));
    let m = match app_ops_store::get_maintenance(&st.pool, app.id).await {
        Ok(Some(m)) => m,
        other => {
            tracing::error!("maintenance of app {} unavailable: {other:?}", app.id);
            return html!(
                "<h2>{title}</h2>{}",
                alert(l, "error.internal"),
                title = title
            );
        }
    };
    let intro = esc(&t(l, "maintenance.intro"));
    let state = esc(&t(
        l,
        if m.on {
            "maintenance.state.on"
        } else {
            "maintenance.state.off"
        },
    ));
    if !can_manage {
        return html!(
            "<h2>{title}</h2><p>{intro}</p><p>{state}</p>",
            title = title,
            intro = intro,
            state = state
        );
    }
    let inner = html!(
        "<p><label><input type=\"checkbox\" name=\"enabled\" value=\"on\"{}> {}</label></p>{}{}{}",
        if m.on { " checked" } else { "" },
        esc(&t(l, "maintenance.enabled")),
        textarea(
            l,
            "maintenance.message",
            "message",
            &m.message,
            "maxlength=\"500\""
        ),
        textarea(
            l,
            "maintenance.allow",
            "allow",
            &m.allow,
            "dir=\"ltr\" spellcheck=\"false\""
        ),
        submit(l, "maintenance.save"),
    );
    html!(
        "<h2>{title}</h2><p>{intro}</p><p>{state}</p>{}",
        form(&format!("/apps/{}/maintenance", app.id), &cx.csrf, &inner),
        title = title,
        intro = intro,
        state = state
    )
}

pub async fn set_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<MaintenanceForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let row = match validate(&f) {
        Ok(v) => v,
        Err(k) => return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    match apps::get_app(&st.pool, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get app failed: {e}"));
        }
    }
    let server = match domain_pages::target(&st, &cx, id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if let Err(r) = domain_pages::enforceable(&st, &cx, server.id, row.on).await {
        return r;
    }
    match app_ops_store::set_maintenance(&st.pool, id, &row).await {
        Ok(true) => {}
        Ok(false) => return not_found(cx.locale),
        Err(e) => {
            return internal(
                cx.locale,
                format_args!("saving maintenance of app {id} failed: {e}"),
            );
        }
    }
    audit(
        &st,
        who(a),
        actions::MAINTENANCE_SET,
        &resource,
        Outcome::Success,
        serde_json::json!({
            "enabled": row.on,
            "allow": row.allow,
            "message_chars": row.message.chars().count(),
        }),
    )
    .await;
    match domain_pages::reapply(&st, &cx, who(a), &resource, &server).await {
        Ok(()) => app_done(id, "maintenance_saved"),
        Err(r) => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(enabled: &str, message: &str, allow: &str) -> MaintenanceForm {
        MaintenanceForm {
            enabled: enabled.into(),
            message: message.into(),
            allow: allow.into(),
        }
    }

    #[test]
    fn the_checkbox_and_the_allowed_addresses_are_read() {
        let m = validate(&form("on", " back soon ", "10.0.0.1, 192.168.0.0/16")).unwrap();
        assert!(m.on);
        assert_eq!(m.message, "back soon");
        assert_eq!(m.allow, "10.0.0.1/32\n192.168.0.0/16");
        assert!(!validate(&form("", "", "")).unwrap().on);
    }

    #[test]
    fn bad_input_is_refused_with_the_matching_key() {
        assert_eq!(
            validate(&form("on", "", "10.0.0.0/40")).unwrap_err(),
            "access.invalid.cidr"
        );
        assert_eq!(
            validate(&form("on", &"x".repeat(501), "")).unwrap_err(),
            "maintenance.invalid.message"
        );
    }
}
