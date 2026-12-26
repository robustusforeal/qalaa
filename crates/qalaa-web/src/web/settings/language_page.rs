//! `/settings/language`: any signed-in user picks the interface language that is saved with
//! the account. A saved language is used before the cookie and `Accept-Language` on every
//! page (see `ctx::locale_of`); `?lang=` still wins for one request and replaces it.

use crate::html;
use crate::web::markup::Markup;
use std::collections::HashMap;

use axum::Form;
use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::store;
use serde::Deserialize;

use crate::web::actions;
use crate::web::common::{audit, internal, nav, need_full, not_found, who};
use crate::web::ctx::Ctx;
use crate::web::html::{alert, esc, form, page, redirect, submit};
use crate::web::lang_switch;
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct LanguageForm {
    language: String,
}

fn language_page(cx: &Ctx, status: StatusCode, error_key: Option<&str>, saved: bool) -> Response {
    let l = cx.locale;
    let inner = html!(
        "<p>{}</p>{}{}<p><label>{}<br><select name=\"language\">{}</select></label></p>{}",
        esc(&t(l, "language.intro")),
        if saved {
            html!("<p>{}</p>", esc(&t(l, "language.saved")))
        } else {
            Markup::default()
        },
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        esc(&t(l, "language.label")),
        lang_switch::options(l),
        submit(l, "language.save"),
    );
    page(
        l,
        status,
        "language.title",
        &nav(cx),
        &form("/settings/language", &cx.csrf, &inner),
    )
}

pub async fn get(
    Extension(cx): Extension<Ctx>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    match need_full(&cx) {
        Ok(_) => language_page(&cx, StatusCode::OK, None, q.contains_key("saved")),
        Err(r) => r,
    }
}

pub async fn post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<LanguageForm>,
) -> Response {
    let a = match need_full(&cx) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(chosen) = Locale::from_code(f.language.trim()) else {
        return language_page(
            &cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("language.invalid"),
            false,
        );
    };
    let user = a.info.user_id;
    match store::set_user_language(&st.pool, user, chosen.code()).await {
        Ok(true) => {}
        Ok(false) => return not_found(cx.locale),
        Err(e) => {
            return internal(cx.locale, format_args!("language not saved: {e}"));
        }
    }
    audit(
        &st,
        who(a),
        actions::LANGUAGE_SET,
        &format!("user:{user}"),
        Outcome::Success,
        serde_json::json!({ "language": chosen.code() }),
    )
    .await;
    redirect("/settings/language?saved=1")
}
