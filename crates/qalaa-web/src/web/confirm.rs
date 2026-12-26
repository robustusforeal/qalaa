//! The confirm step of a destructive POST. It works without JavaScript: the first post answers
//! with a page that names the object, and its form sends the same post again with `confirm=yes`.

use crate::html;
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::i18n::t;

use crate::web::common::nav;
use crate::web::ctx::Ctx;
use crate::web::html::{esc, form, hidden, page, submit_danger};

/// The page to answer with, or `None` when this post is already the confirmation. `action` is
/// the label key of the button, `effect` the key of the sentence on what goes with `name`, and
/// `fields` what the handler reads from the form and so has to be sent again.
pub fn ask(
    cx: &Ctx,
    action: &str,
    name: &str,
    effect: &str,
    back: &str,
    fields: &[(&str, &str)],
) -> Option<Response> {
    if cx.side.confirmed {
        return None;
    }
    let l = cx.locale;
    let mut inner = hidden("confirm", "yes");
    for (k, v) in fields {
        inner.push(hidden(k, v));
    }
    inner.push(submit_danger(l, action));
    let body = html!(
        "<p><strong>{}: <bdi>{}</bdi></strong></p><p>{}</p>{}<p><a href=\"{}\">{}</a></p>",
        esc(&t(l, action)),
        esc(name),
        esc(&t(l, effect)),
        form(&cx.side.action, &cx.csrf, &inner),
        esc(back),
        esc(&t(l, "confirm.cancel")),
    );
    Some(page(l, StatusCode::OK, "confirm.title", &nav(cx), &body))
}
