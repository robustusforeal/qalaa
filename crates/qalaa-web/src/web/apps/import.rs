//! Import from another panel's export: paste, preview, apply. Apps are only
//! registered (database rows). Nothing is deployed, started or fetched, and env values
//! are never shown: the preview shows counts, and the plan reaches the apply step as a
//! sealed field bound to the user. Needs the same permission as creating an app.

use crate::html;
use crate::web::markup::Markup;
use qalaa_core::clock::now_secs;

use axum::Form;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::apps::import::{
    self as import, Applied, ApplyError, PlannedApp, Skipped, UNPINNED_DIGEST,
};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store::{self, ServerRecord};
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, who};
use crate::web::ctx::Ctx;
use crate::web::html::{
    alert, err_attrs, err_if, err_msg, esc, form, hidden, page, submit, textarea_err,
};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct PreviewForm {
    server: String,
    #[serde(default)]
    json: String,
}

#[derive(Deserialize)]
pub struct ApplyForm {
    plan: String,
}

fn input_form(
    cx: &Ctx,
    status: StatusCode,
    servers: &[ServerRecord],
    error: Option<&str>,
) -> Response {
    let l = cx.locale;
    let server_err = err_if(error, &["apps.invalid.server"]);
    let server_attrs = server_err.map(|_| err_attrs("server")).unwrap_or_default();
    let server_msg = server_err
        .map(|k| err_msg(l, "server", k))
        .unwrap_or_default();
    let json_err = err_if(
        error,
        &[
            "import.error.too_big",
            "import.error.json",
            "import.error.too_many",
        ],
    );
    let options: Markup = servers
        .iter()
        .map(|s| html!("<option value=\"{}\">{}</option>", s.id, esc(&s.name)))
        .collect::<Markup>();
    let inner = html!(
        "<p>{}</p>{}<p><label>{}<br><select name=\"server\" required{server_attrs}>{options}</select></label>{server_msg}</p>{}{}",
        esc(&t(l, "import.intro")),
        error.map(|k| alert(l, k)).unwrap_or_default(),
        esc(&t(l, "import.field.server")),
        textarea_err(
            l,
            "import.field.json",
            "json",
            "",
            "required rows=\"14\" dir=\"ltr\" autocomplete=\"off\" spellcheck=\"false\"",
            json_err
        ),
        submit(l, "import.preview"),
        server_attrs = server_attrs,
        options = options,
        server_msg = server_msg,
    );
    page(
        l,
        status,
        "import.title",
        &nav(cx),
        &form("/apps/import", &cx.csrf, &inner),
    )
}

async fn servers_or_page(st: &AppState, cx: &Ctx) -> Result<Vec<ServerRecord>, Response> {
    match store::list_server_records(&st.pool).await {
        Ok(s) if s.is_empty() => Err(page(
            cx.locale,
            StatusCode::OK,
            "import.title",
            &nav(cx),
            &alert(cx.locale, "import.no_servers"),
        )),
        Ok(s) => Ok(s),
        Err(e) => Err(internal(
            cx.locale,
            format_args!("list servers failed: {e}"),
        )),
    }
}

pub async fn get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, "apps").await {
        return r;
    }
    match servers_or_page(&st, &cx).await {
        Ok(s) => input_form(&cx, StatusCode::OK, &s, None),
        Err(r) => r,
    }
}

fn skipped_table(l: Locale, skipped: &[Skipped]) -> Markup {
    if skipped.is_empty() {
        return Markup::default();
    }
    let rows: Markup = skipped
        .iter()
        .map(|s| {
            html!(
                "<tr><td>{}</td><td>{}</td></tr>",
                esc(&s.label),
                esc(&t(l, s.reason))
            )
        })
        .collect::<Markup>();
    html!(
        "<h2>{}</h2><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "import.skipped")),
        esc(&t(l, "import.col.name")),
        esc(&t(l, "import.col.reason")),
        rows = rows,
    )
}

pub async fn preview_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<PreviewForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, "apps").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let servers = match servers_or_page(&st, &cx).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let server = Uuid::parse_str(f.server.trim())
        .ok()
        .filter(|id| servers.iter().any(|s| s.id == *id));
    let Some(server) = server else {
        return input_form(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            &servers,
            Some("apps.invalid.server"),
        );
    };
    let plan = match import::parse(&f.json) {
        Ok(p) => p,
        Err(key) => return input_form(&cx, StatusCode::UNPROCESSABLE_ENTITY, &servers, Some(key)),
    };
    let rows: Markup = plan
        .apps
        .iter()
        .map(|p| {
            html!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\" dir=\"ltr\">{}:{}</td><td>{}</td><td>{}</td></tr>",
                esc(&p.name),
                esc(&p.repo),
                esc(&p.tag),
                p.port,
                p.env.len(),
            )
        })
        .collect::<Markup>();
    let mut body = Markup::default();
    if plan.apps.is_empty() {
        body.push(html!("<p>{}</p>", esc(&t(l, "import.nothing"))));
    } else {
        body.push(html!(
            "<h2>{}</h2><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
            esc(&t(l, "import.will_create")),
            esc(&t(l, "import.col.name")),
            esc(&t(l, "import.col.image")),
            esc(&t(l, "import.col.port")),
            esc(&t(l, "import.col.env")), rows = rows,
        ));
        if plan.apps.iter().any(|p| p.digest == UNPINNED_DIGEST) {
            body.push(html!("<p>{}</p>", esc(&t(l, "import.unpinned"))));
        }
    }
    if plan.dropped_env > 0 {
        body.push(html!(
            "<p>{} {}</p>",
            esc(&t(l, "import.dropped_env")),
            plan.dropped_env
        ));
    }
    body.push(skipped_table(l, &plan.skipped));
    if !plan.apps.is_empty() {
        let Some(sealed) = import::seal_plan(
            &st.vault,
            a.info.user_id,
            server,
            u64::try_from(now_secs()).unwrap_or(0),
            &plan.apps,
        ) else {
            return internal(l, format_args!("sealing an import plan failed"));
        };
        let inner = html!("{}{}", hidden("plan", &sealed), submit(l, "import.apply"));
        body.push(form("/apps/import/apply", &cx.csrf, &inner));
    }
    page(l, StatusCode::OK, "import.preview.title", &nav(&cx), &body)
}

fn detail(
    server: Uuid,
    planned: &[PlannedApp],
    created: &[(Uuid, String)],
    skipped: &[Skipped],
) -> serde_json::Value {
    serde_json::json!({
        "server": server,
        "planned": planned.len(),
        "created": created.iter().map(|(_, n)| n.as_str()).collect::<Vec<_>>(),
        "skipped": skipped.len(),
    })
}

pub async fn apply_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<ApplyForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, "apps").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let Some((server, planned)) = import::open_plan(
        &st.vault,
        a.info.user_id,
        u64::try_from(now_secs()).unwrap_or(0),
        &f.plan,
    ) else {
        return page(
            l,
            StatusCode::UNPROCESSABLE_ENTITY,
            "import.title",
            &nav(&cx),
            &alert(l, "import.plan_expired"),
        );
    };
    let done = import::apply(&st.pool, &st.vault, server, &planned).await;
    if done.stopped == Some(ApplyError::NoServer) && done.created.is_empty() {
        return page(
            l,
            StatusCode::UNPROCESSABLE_ENTITY,
            "import.title",
            &nav(&cx),
            &alert(l, "apps.invalid.server"),
        );
    }
    // A partial import is audited and listed too: what it created stays.
    audit(
        &st,
        who(a),
        actions::APP_IMPORT,
        &format!("server:{server}"),
        if done.stopped.is_none() {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        detail(server, &planned, &done.created, &done.skipped),
    )
    .await;
    result_page(&cx, &done)
}

fn result_page(cx: &Ctx, done: &Applied) -> Response {
    let l = cx.locale;
    let list: Markup = done
        .created
        .iter()
        .map(|(id, name)| html!("<li><a href=\"/apps/{id}\">{}</a></li>", esc(name), id = id))
        .collect::<Markup>();
    let created = if !done.created.is_empty() {
        html!(
            "<h2>{}</h2><ul>{list}</ul>",
            esc(&t(l, "import.done.created")),
            list = list
        )
    } else if done.stopped.is_none() {
        html!("<p>{}</p>", esc(&t(l, "import.done.none")))
    } else {
        Markup::default()
    };
    let (status, stopped) = if done.stopped.is_some() {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            alert(l, "import.done.stopped"),
        )
    } else {
        (StatusCode::OK, Markup::default())
    };
    let body = html!(
        "{stopped}{created}{}",
        skipped_table(l, &done.skipped),
        stopped = stopped,
        created = created
    );
    page(l, status, "import.done.title", &nav(cx), &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn body_of(r: Response) -> String {
        let Ok(b) = axum::body::to_bytes(r.into_body(), 1 << 20).await else {
            panic!("the body could not be read");
        };
        String::from_utf8_lossy(&b).into_owned()
    }

    fn cx() -> Ctx {
        Ctx {
            locale: Locale::En,
            csrf: "tok".into(),
            ip: "203.0.113.9".into(),
            side: Default::default(),
            session: None,
        }
    }

    #[tokio::test]
    async fn a_stopped_import_lists_what_was_created() {
        let done = Applied {
            created: vec![(Uuid::nil(), "first".into())],
            stopped: Some(ApplyError::Store),
            ..Applied::default()
        };
        let r = result_page(&cx(), &done);
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let h = body_of(r).await;
        assert!(h.contains(">first</a>") && h.contains("role=\"alert\""));
    }

    #[tokio::test]
    async fn each_import_error_marks_the_field_that_owns_it() {
        for (key, field_name) in [
            ("import.error.json", "json"),
            ("import.error.too_big", "json"),
            ("apps.invalid.server", "server"),
        ] {
            let r = input_form(&cx(), StatusCode::UNPROCESSABLE_ENTITY, &[], Some(key));
            let h = body_of(r).await;
            assert_eq!(h.matches("aria-invalid=\"true\"").count(), 1, "{key}");
            assert!(
                h.contains(&format!("aria-describedby=\"{field_name}-err\"")),
                "{key}"
            );
            assert!(
                h.contains(&format!("<span id=\"{field_name}-err\"")),
                "{key}"
            );
            assert!(h.contains("role=\"alert\""), "the summary stays");
        }
        let clean = body_of(input_form(&cx(), StatusCode::OK, &[], None)).await;
        assert!(!clean.contains("aria-invalid"));
    }
}
