//! "New from template": the list of built-in one-click apps. Picking one opens the
//! normal new-app form pre-filled (see `apps::new_get`); nothing is created here.

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::t;
use qalaa_core::templates::TEMPLATES;

use super::apps::desc;
use super::common::{authorize, nav};
use super::ctx::Ctx;
use super::html::{esc, page};
use super::state::AppState;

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
    let body = format!(
        "<p>{}</p><table><thead><tr><th>{}</th><th></th><th>{}</th><th></th></tr></thead>\
         <tbody>{rows}</tbody></table>",
        esc(&t(l, "templates.intro")),
        esc(&t(l, "apps.col.name")),
        esc(&t(l, "templates.image")),
    );
    page(l, StatusCode::OK, "templates.title", &nav(&cx), &body)
}
