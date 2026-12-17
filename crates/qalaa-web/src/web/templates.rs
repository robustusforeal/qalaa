//! "New from template": the list of built-in one-click apps. Picking one opens the
//! normal new-app form pre-filled (see `apps::new_get`); nothing is created here.

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::auth::policy::Action;
use qalaa_core::database::Engine;
use qalaa_core::i18n::t;
use qalaa_core::templates::TEMPLATES;

use super::apps::desc;
use super::common::{authorize, nav};
use super::ctx::Ctx;
use super::html::{esc, page};
use super::state::AppState;

fn db_desc_key(e: Engine) -> &'static str {
    match e {
        Engine::Postgres => "templates.db.postgres",
        Engine::Mysql => "templates.db.mysql",
        Engine::Redis => "templates.db.redis",
    }
}

pub async fn list_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageApps, "apps").await {
        return r;
    }
    let l = cx.locale;
    let rows: String = TEMPLATES
        .iter()
        .map(|x| {
            format!(
                "<tr><td>{name}</td><td>{desc}</td><td class=\"mono\" dir=\"ltr\">{repo}:{tag}</td>\
                 <td><a href=\"/apps/new?template={id}\">{use_}</a></td></tr>",
                name = esc(x.name),
                desc = esc(desc(l, x)),
                repo = esc(x.repo),
                tag = esc(x.tag),
                id = x.id,
                use_ = esc(&t(l, "templates.use")),
            )
        })
        .collect();
    // The databases are created by the managed database path, which gives each a
    // persistent volume and a generated password; the form there is pre-selected.
    let db_rows: String = Engine::ALL
        .iter()
        .map(|e| {
            format!(
                "<tr><td>{name}</td><td>{desc}</td><td class=\"mono\" dir=\"ltr\">{repo}:{tag}</td>\
                 <td><a href=\"/databases/new?engine={id}\">{use_}</a></td></tr>",
                name = esc(&t(l, &format!("databases.engine.{}", e.as_str()))),
                desc = esc(&t(l, db_desc_key(*e))),
                repo = esc(e.repo()),
                tag = esc(e.tag()),
                id = e.as_str(),
                use_ = esc(&t(l, "templates.use")),
            )
        })
        .collect();
    let head = format!(
        "<tr><th scope=\"col\">{}</th><th scope=\"col\"></th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr>",
        esc(&t(l, "apps.col.name")),
        esc(&t(l, "templates.image")),
    );
    let body = format!(
        "<p>{}</p><table><thead>{head}</thead><tbody>{rows}</tbody></table>\
         <h2>{}</h2><p>{}</p><table><thead>{head}</thead><tbody>{db_rows}</tbody></table>",
        esc(&t(l, "templates.intro")),
        esc(&t(l, "templates.databases")),
        esc(&t(l, "templates.databases_note")),
    );
    page(l, StatusCode::OK, "templates.title", &nav(&cx), &body)
}
