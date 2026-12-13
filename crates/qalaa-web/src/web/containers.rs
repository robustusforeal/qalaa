//! Lists the containers running on a server that Qalaa does not manage. Read only.

use std::time::Duration;

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store;
use qalaa_ssh::Discovered;
use uuid::Uuid;

use super::common::{authorize, internal, nav, not_found};
use super::ctx::Ctx;
use super::html::{alert, esc, page};
use super::servers::docker_of;
use super::state::AppState;

const LIST_LIMIT: Duration = Duration::from_secs(15);

fn render(l: Locale, found: &[Discovered]) -> String {
    let intro = format!("<p>{}</p>", esc(&t(l, "containers.intro")));
    if found.is_empty() {
        return format!("{intro}<p>{}</p>", esc(&t(l, "containers.empty")));
    }
    let rows: String = found
        .iter()
        .map(|d| {
            format!(
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                esc(&d.name),
                esc(&d.image)
            )
        })
        .collect();
    format!(
        "{intro}<table><thead><tr><th>{}</th><th>{}</th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "containers.col.name")),
        esc(&t(l, "containers.col.image")),
    )
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ViewServers, "containers").await {
        return r;
    }
    let l = cx.locale;
    let server = match store::get_server(&st.pool, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(l),
        Err(e) => {
            tracing::error!("containers server lookup failed: {e}");
            return internal(l);
        }
    };
    let body =
        match tokio::time::timeout(LIST_LIMIT, docker_of(&server).unmanaged_containers()).await {
            Ok(Ok(found)) => render(l, &found),
            Ok(Err(e)) => {
                tracing::warn!("containers of {} not listed: {e}", server.name);
                alert(l, "containers.error")
            }
            Err(_) => alert(l, "containers.error"),
        };
    page(l, StatusCode::OK, "containers.title", &nav(&cx), &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_images_are_escaped() {
        let d = Discovered {
            name: "web".into(),
            image: "<img>".into(),
        };
        let html = render(Locale::En, &[d]);
        assert!(html.contains("&lt;img&gt;"));
        assert!(!html.contains("<img>"));
    }

    #[test]
    fn nothing_found_says_so() {
        assert!(render(Locale::En, &[]).contains("No unmanaged containers"));
    }
}
