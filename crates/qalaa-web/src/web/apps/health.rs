//! The health check settings of an app: on or off, the path, which statuses count as
//! healthy and how long a new version gets. Owner and Admin edit them; everyone with
//! access to the app sees them. A change applies from the next deploy.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::deploy::{Expect, parse_health_path, parse_health_timeout};
use qalaa_core::i18n::t;
use qalaa_core::status::health_store::{self as health_store, HealthSettings};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{alert, app_done, esc, field, form, submit};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct HealthForm {
    /// A checkbox: present ("on") when ticked, absent otherwise.
    #[serde(default)]
    enabled: String,
    path: String,
    expect: String,
    timeout: String,
}

/// Input checked into the stored shape. The error is the i18n key to show.
fn validate(f: &HealthForm) -> Result<HealthSettings, &'static str> {
    Ok(HealthSettings {
        enabled: !f.enabled.is_empty(),
        path: parse_health_path(f.path.trim())?,
        expect: Expect::parse(f.expect.trim())?,
        timeout_secs: parse_health_timeout(&f.timeout)?,
    })
}

pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, can_manage: bool) -> Markup {
    let l = cx.locale;
    let title = esc(&t(l, "health.title"));
    let s = match health_store::get(&st.pool, app.id).await {
        Ok(Some(s)) => s,
        other => {
            tracing::error!("health settings of app {} unavailable: {other:?}", app.id);
            return html!(
                "<h2>{title}</h2>{}",
                alert(l, "error.internal"),
                title = title
            );
        }
    };
    let intro = esc(&t(l, "health.intro"));
    if !can_manage {
        let state = if s.enabled {
            html!(
                "{} <span class=\"mono\" dir=\"ltr\">{}</span>, {}, {}",
                esc(&t(l, "health.state.on")),
                esc(&s.path),
                esc(&t(l, &format!("health.expect.{}", s.expect.as_str()))),
                s.timeout_secs
            )
        } else {
            esc(&t(l, "health.state.off"))
        };
        return html!(
            "<h2>{title}</h2><p>{intro}</p><p>{state}</p>",
            title = title,
            intro = intro,
            state = state
        );
    }
    let option = |e: Expect| {
        html!(
            "<option value=\"{v}\"{sel}>{label}</option>",
            v = e.as_str(),
            sel = if e == s.expect { " selected" } else { "" },
            label = esc(&t(l, &format!("health.expect.{}", e.as_str()))),
        )
    };
    let inner = html!(
        "<p><label><input type=\"checkbox\" name=\"enabled\" value=\"on\"{}> {}</label></p>{}\
         <p><label>{}<br><select name=\"expect\">{}{}</select></label></p>{}{}",
        if s.enabled { " checked" } else { "" },
        esc(&t(l, "health.enabled")),
        field(
            l,
            "apps.field.health",
            "path",
            "text",
            &s.path,
            "required maxlength=\"200\" dir=\"ltr\" spellcheck=\"false\""
        ),
        esc(&t(l, "health.expect")),
        option(Expect::Ok2xx3xx),
        option(Expect::Ok2xx),
        field(
            l,
            "health.timeout",
            "timeout",
            "number",
            &s.timeout_secs.to_string(),
            "required min=\"5\" max=\"600\" dir=\"ltr\""
        ),
        submit(l, "health.save"),
    );
    html!(
        "<h2>{title}</h2><p>{intro}</p>{}",
        form(&format!("/apps/{}/health", app.id), &cx.csrf, &inner),
        title = title,
        intro = intro
    )
}

pub async fn set_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<HealthForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let settings = match validate(&f) {
        Ok(s) => s,
        Err(k) => return refused(&cx, StatusCode::UNPROCESSABLE_ENTITY, k),
    };
    match apps::get_app(&st.pool, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("get app failed: {e}"));
        }
    }
    match health_store::save(&st.pool, id, &settings).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::HEALTH_SET,
                &resource,
                Outcome::Success,
                serde_json::json!({
                    "enabled": settings.enabled,
                    "path": settings.path,
                    "expect": settings.expect.as_str(),
                    "timeout_secs": settings.timeout_secs,
                }),
            )
            .await;
            app_done(id, "health_saved")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(
            cx.locale,
            format_args!("saving health settings of app {id} failed: {e}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(enabled: &str, path: &str, expect: &str, timeout: &str) -> HealthForm {
        HealthForm {
            enabled: enabled.into(),
            path: path.into(),
            expect: expect.into(),
            timeout: timeout.into(),
        }
    }

    #[test]
    fn accepts_good_input_and_reads_the_checkbox() {
        let s = validate(&form("on", " /healthz ", "2xx", "30")).unwrap();
        assert_eq!(
            (s.enabled, s.path.as_str(), s.expect, s.timeout_secs),
            (true, "/healthz", Expect::Ok2xx, 30)
        );
        assert!(!validate(&form("", "/", "2xx3xx", "60")).unwrap().enabled);
    }

    #[test]
    fn refuses_bad_input_with_the_matching_key() {
        assert_eq!(
            validate(&form("on", "healthz", "2xx", "30")).unwrap_err(),
            "apps.invalid.health"
        );
        assert_eq!(
            validate(&form("on", "/", "5xx", "30")).unwrap_err(),
            "apps.invalid.health_expect"
        );
        assert_eq!(
            validate(&form("on", "/", "2xx", "1")).unwrap_err(),
            "apps.invalid.health_timeout"
        );
    }
}
