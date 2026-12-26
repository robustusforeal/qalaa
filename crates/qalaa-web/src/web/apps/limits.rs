//! CPU and memory limits of an app. Owner and Admin edit them; everyone with access to
//! the app sees them next to the current use. A change applies from the next deploy.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::ops_store::{self as app_ops_store, Limits};
use qalaa_core::apps::{self, AppRecord};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::limits::{parse_cpus, parse_memory};
use qalaa_core::monitor::Entity;
use qalaa_core::monitor::store::{self as mstore, Latest};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::deploys::deploy::refused;
use crate::web::html::{alert, app_done, esc, field, form, submit};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct LimitsForm {
    memory: String,
    cpus: String,
}

/// Input checked into the stored shape. The error is the i18n key to show.
fn validate(f: &LimitsForm) -> Result<Limits, &'static str> {
    Ok(Limits {
        memory: parse_memory(&f.memory)?,
        cpus: parse_cpus(&f.cpus)?,
    })
}

fn value_of(latest: &[Latest], target: &str, metric: &str) -> Option<f64> {
    latest
        .iter()
        .find(|m| m.target == target && m.metric == metric)
        .map(|m| m.value)
}

/// The usage lines. Docker reports memory as a percent of the limit when one is set, and
/// of the server memory otherwise; CPU is a percent of one core.
fn usage_rows(l: Locale, limits: &Limits, mem: Option<f64>, cpu: Option<f64>) -> Markup {
    let none = esc(&t(l, "limits.usage.none"));
    let mem_text = mem.map_or_else(
        || none.clone(),
        |v| {
            let key = if limits.memory.is_empty() {
                "limits.usage.memory_server"
            } else {
                "limits.usage.memory_value"
            };
            esc(&t(l, key).replace("{pct}", &format!("{v:.1}")))
        },
    );
    let cpu_text = cpu.map_or(none, |v| {
        esc(&t(l, "limits.usage.cpu_value").replace("{pct}", &format!("{v:.1}")))
    });
    html!(
        "<tr><th scope=\"row\">{}</th><td>{mem_text}</td></tr><tr><th scope=\"row\">{}</th><td>{cpu_text}</td></tr>",
        esc(&t(l, "limits.usage.memory")),
        esc(&t(l, "limits.usage.cpu")),
        mem_text = mem_text,
        cpu_text = cpu_text,
    )
}

pub async fn section(st: &AppState, cx: &Ctx, app: &AppRecord, can_manage: bool) -> Markup {
    let l = cx.locale;
    let title = esc(&t(l, "limits.title"));
    let limits = match app_ops_store::get_limits(&st.pool, app.id).await {
        Ok(Some(v)) => v,
        other => {
            tracing::error!("limits of app {} unavailable: {other:?}", app.id);
            return html!(
                "<h2>{title}</h2>{}",
                alert(l, "error.internal"),
                title = title
            );
        }
    };
    let (mem, cpu) = match (&app.current_container, mstore::latest(&st.pool).await) {
        (Some(c), Ok(latest)) => {
            let target = Entity::Container(c.clone()).target(app.server_id);
            (
                value_of(&latest, &target, "container_mem_pct"),
                value_of(&latest, &target, "container_cpu_pct"),
            )
        }
        (_, Err(e)) => {
            tracing::warn!("latest metrics unavailable: {e}");
            (None, None)
        }
        _ => (None, None),
    };
    let shown = |v: &str| {
        if v.is_empty() {
            esc(&t(l, "limits.none"))
        } else {
            esc(v)
        }
    };
    let rows = html!(
        "<table><tr><th scope=\"row\">{}</th><td class=\"mono\" dir=\"ltr\">{}</td></tr>\
         <tr><th scope=\"row\">{}</th><td class=\"mono\" dir=\"ltr\">{}</td></tr>{}</table>",
        esc(&t(l, "limits.memory")),
        shown(&limits.memory),
        esc(&t(l, "limits.cpus")),
        shown(&limits.cpus),
        usage_rows(l, &limits, mem, cpu),
    );
    let intro = esc(&t(l, "limits.intro"));
    let edit = if can_manage {
        let inner = html!(
            "{}{}{}",
            field(
                l,
                "limits.memory",
                "memory",
                "text",
                &limits.memory,
                "maxlength=\"16\" dir=\"ltr\" spellcheck=\"false\""
            ),
            field(
                l,
                "limits.cpus",
                "cpus",
                "text",
                &limits.cpus,
                "maxlength=\"12\" dir=\"ltr\" spellcheck=\"false\""
            ),
            submit(l, "limits.save"),
        );
        form(&format!("/apps/{}/limits", app.id), &cx.csrf, &inner)
    } else {
        Markup::default()
    };
    html!(
        "<h2>{title}</h2><p>{intro}</p>{rows}{edit}",
        title = title,
        intro = intro,
        rows = rows,
        edit = edit
    )
}

pub async fn set_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<LimitsForm>,
) -> Response {
    let resource = format!("app:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let limits = match validate(&f) {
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
    match app_ops_store::set_limits(&st.pool, id, &limits).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::LIMITS_SET,
                &resource,
                Outcome::Success,
                serde_json::json!({ "memory": limits.memory, "cpus": limits.cpus }),
            )
            .await;
            app_done(id, "limits_saved")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(
            cx.locale,
            format_args!("saving limits of app {id} failed: {e}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(memory: &str, cpus: &str) -> LimitsForm {
        LimitsForm {
            memory: memory.into(),
            cpus: cpus.into(),
        }
    }

    #[test]
    fn empty_means_no_limit_and_good_values_are_normalized() {
        let none = validate(&form("", " ")).unwrap();
        assert_eq!(none, Limits::default());
        let l = validate(&form(" 512M ", "0.50")).unwrap();
        assert_eq!((l.memory.as_str(), l.cpus.as_str()), ("512m", "0.5"));
    }

    #[test]
    fn bad_values_are_refused_with_the_matching_key() {
        assert_eq!(
            validate(&form("lots", "")).unwrap_err(),
            "apps.invalid.memory"
        );
        assert_eq!(validate(&form("", "0")).unwrap_err(), "apps.invalid.cpus");
        assert_eq!(
            validate(&form("1g;id", "")).unwrap_err(),
            "apps.invalid.memory"
        );
    }

    #[test]
    fn usage_reads_the_right_wording_for_limited_and_unlimited_apps() {
        let latest = [Latest {
            target: "container:s/c".into(),
            metric: "container_mem_pct".into(),
            value: 42.0,
            age_secs: 3.0,
        }];
        assert_eq!(
            value_of(&latest, "container:s/c", "container_mem_pct"),
            Some(42.0)
        );
        assert_eq!(
            value_of(&latest, "container:s/c", "container_cpu_pct"),
            None
        );
        let limited = Limits {
            memory: "512m".into(),
            cpus: String::new(),
        };
        let html = usage_rows(Locale::En, &limited, Some(42.0), None);
        assert!(html.contains("42.0% of the memory limit"), "{html}");
        assert!(html.contains("No recent measurement"));
        let html = usage_rows(Locale::En, &Limits::default(), Some(1.5), Some(7.0));
        assert!(html.contains("1.5% of the server memory"));
        assert!(html.contains("7.0% of one core"));
    }
}
