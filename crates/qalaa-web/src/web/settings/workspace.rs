//! The workspace file: paste it, read the plan, apply it. Needs the same permission as creating
//! an app. The plan is shown first and applying re-reads the file and the panel, and refuses if
//! the plan is no longer the one that was shown. The file holds no secret values (see
//! `qalaa_core::workspace`), so it travels in the form as plain text and nothing is sealed.

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::workspace::{self, Change, Issue, Plan, Workspace};
use serde::Deserialize;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, who};
use crate::web::ctx::Ctx;
use crate::web::html::{alert, esc, form, hidden, page, submit, textarea_err};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct FileForm {
    #[serde(default)]
    file: String,
}

#[derive(Deserialize)]
pub struct ApplyForm {
    #[serde(default)]
    file: String,
    digest: String,
}

fn issue_list(l: Locale, issues: &[Issue]) -> Markup {
    if issues.is_empty() {
        return Markup::default();
    }
    let items: Markup = issues
        .iter()
        .map(|i| {
            html!(
                "<li><span class=\"mono\" dir=\"ltr\">{}</span>: {}</li>",
                esc(&i.at),
                esc(&t(l, i.key))
            )
        })
        .collect::<Markup>();
    html!(
        "<div role=\"alert\"><p>{}</p><ul>{items}</ul></div>",
        esc(&t(l, "workspace.issues")),
        items = items
    )
}

fn input_page(cx: &Ctx, status: StatusCode, text: &str, issues: &[Issue]) -> Response {
    let l = cx.locale;
    let inner = html!(
        "<p>{}</p>{}{}{}",
        esc(&t(l, "workspace.intro")),
        issue_list(l, issues),
        textarea_err(
            l,
            "workspace.field.file",
            "file",
            text,
            "required rows=\"18\" dir=\"ltr\" autocomplete=\"off\" spellcheck=\"false\"",
            None
        ),
        submit(l, "workspace.plan"),
    );
    page(
        l,
        status,
        "workspace.title",
        &nav(cx),
        &form("/workspace/plan", &cx.csrf, &inner),
    )
}

pub async fn get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, "workspace").await {
        return r;
    }
    input_page(&cx, StatusCode::OK, "", &[])
}

fn change_row(l: Locale, c: &Change) -> Markup {
    let (app, what, detail) = match c {
        Change::CreateApp { app: a, .. } => {
            let hosts = if a.domains.is_empty() {
                "-".to_owned()
            } else {
                a.domains.join(", ")
            };
            let health = a
                .health
                .as_ref()
                .map_or_else(|| t(l, "workspace.defaults"), workspace::health_text);
            (
                a.name.as_str(),
                "workspace.change.create",
                format!("{}, {}:{}, {hosts}, {health}", a.server, a.image, a.port),
            )
        }
        Change::SetHealth {
            app, from, health, ..
        } => (
            app.as_str(),
            "workspace.change.health",
            format!(
                "{} => {}",
                workspace::health_text(from),
                workspace::health_text(health)
            ),
        ),
        Change::AddDomain { app, host, .. } => {
            (app.as_str(), "workspace.change.domain", host.clone())
        }
    };
    html!(
        "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\" dir=\"ltr\">{}</td></tr>",
        esc(app),
        esc(&t(l, what)),
        esc(&detail)
    )
}

fn table(l: Locale, title_key: &str, rows: &Markup) -> Markup {
    html!(
        "<h2>{}</h2><table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, title_key)),
        esc(&t(l, "workspace.col.app")),
        esc(&t(l, "workspace.col.what")),
        esc(&t(l, "workspace.col.detail")),
        rows = rows,
    )
}

fn plan_body(cx: &Ctx, file: &str, plan: &Plan) -> Markup {
    let l = cx.locale;
    let mut body = Markup::default();
    if plan.changes.is_empty() {
        body.push(html!("<p>{}</p>", esc(&t(l, "workspace.no_changes"))));
    } else {
        let rows: Markup = plan
            .changes
            .iter()
            .map(|c| change_row(l, c))
            .collect::<Markup>();
        body.push(table(l, "workspace.changes", &rows));
        if plan
            .changes
            .iter()
            .any(|c| matches!(c, Change::CreateApp { .. }))
        {
            body.push(html!("<p>{}</p>", esc(&t(l, "workspace.unpinned"))));
        }
    }
    if !plan.notes.is_empty() {
        let rows: Markup = plan
            .notes
            .iter()
            .map(|n| {
                html!(
                    "<tr><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\" dir=\"ltr\">{}</td></tr>",
                    esc(&n.app),
                    esc(&t(l, n.kind.label_key())),
                    esc(&n.detail)
                )
            })
            .collect::<Markup>();
        body.push(table(l, "workspace.notes", &rows));
    }
    if !plan.changes.is_empty() {
        let inner = html!(
            "{}{}{}",
            hidden("file", file),
            hidden("digest", &plan.digest()),
            submit(l, "workspace.apply")
        );
        body.push(form("/workspace/apply", &cx.csrf, &inner));
    }
    body
}

/// Reads the file and the panel and makes the plan. `Err` is the page to answer with.
async fn make_plan(st: &AppState, cx: &Ctx, text: &str) -> Result<(Workspace, Plan), Response> {
    let file = match workspace::parse(text) {
        Ok(f) => f,
        Err(issues) => {
            return Err(input_page(
                cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                // A rejected file is never shown again: it may hold a pasted secret.
                "",
                &issues,
            ));
        }
    };
    let wanted: Vec<String> = file.apps.iter().map(|a| a.name.clone()).collect();
    match workspace::current(&st.pool, &st.vault, &wanted).await {
        Ok((panel, servers)) => {
            let plan = workspace::plan(&file, &servers, &panel);
            Ok((file, plan))
        }
        Err(e) => Err(internal(
            cx.locale,
            format_args!("reading the panel for a workspace plan failed: {e}"),
        )),
    }
}

pub async fn plan_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<FileForm>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, "workspace").await {
        return r;
    }
    match make_plan(&st, &cx, &f.file).await {
        Ok((_, plan)) => page(
            cx.locale,
            StatusCode::OK,
            "workspace.plan.title",
            &nav(&cx),
            &plan_body(&cx, &f.file, &plan),
        ),
        Err(r) => r,
    }
}

pub async fn apply_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<ApplyForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, "workspace").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let (_, plan) = match make_plan(&st, &cx, &f.file).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    if plan.digest() != f.digest {
        return page(
            l,
            StatusCode::CONFLICT,
            "workspace.title",
            &nav(&cx),
            &alert(l, "workspace.stale"),
        );
    }
    match workspace::apply(&st.pool, &st.vault, &plan.changes).await {
        Ok(done) => {
            audit(
                &st,
                who(a),
                actions::WORKSPACE_APPLY,
                "workspace",
                Outcome::Success,
                serde_json::json!({
                    "plan": plan.digest(),
                    "created": done.created,
                    "health_set": done.health_set,
                    "domains_added": done.domains_added,
                    "skipped": done.skipped,
                }),
            )
            .await;
            let created: Markup = done
                .created
                .iter()
                .map(|n| html!("<li>{}</li>", esc(n)))
                .collect::<Markup>();
            let body = html!(
                "<ul><li>{}: {}</li><li>{}: {}</li><li>{}: {}</li><li>{}: {}</li></ul>{}{}",
                esc(&t(l, "workspace.done.created")),
                done.created.len(),
                esc(&t(l, "workspace.done.health")),
                done.health_set,
                esc(&t(l, "workspace.done.domains")),
                done.domains_added,
                esc(&t(l, "workspace.done.skipped")),
                done.skipped,
                if created.is_empty() {
                    Markup::default()
                } else {
                    html!("<ul>{created}</ul>", created = created)
                },
                if done.skipped > 0 {
                    alert(l, "workspace.done.skipped_warn")
                } else {
                    Markup::default()
                },
            );
            page(l, StatusCode::OK, "workspace.done.title", &nav(&cx), &body)
        }
        Err(e) => {
            tracing::error!("applying a workspace plan failed: {e}");
            audit(
                &st,
                who(a),
                actions::WORKSPACE_APPLY,
                "workspace",
                Outcome::Failure,
                serde_json::json!({ "plan": plan.digest() }),
            )
            .await;
            internal(l, "workspace import failed")
        }
    }
}
