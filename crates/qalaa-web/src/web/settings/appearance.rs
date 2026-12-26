//! The Owner's appearance page: accent color, theme, density and panel name. The saved
//! values are validated by `qalaa_core::appearance` and kept in memory for the page shell.

use crate::html;
use crate::web::markup::Markup;
use std::collections::HashMap;

use axum::Form;
use axum::extract::Request;
use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use qalaa_core::appearance::{self, Appearance, Density, NAME_MAX_CHARS, Theme};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, who};
use crate::web::ctx::Ctx;
use crate::web::html::{LOOK, alert, esc, field, form, page, redirect, submit};
use crate::web::state::AppState;

/// Draws every page of the request with the saved appearance.
pub async fn look_mw(State(st): State<AppState>, req: Request, next: Next) -> Response {
    LOOK.scope(st.look.get(), next.run(req)).await
}

fn select(
    l: Locale,
    label_key: &str,
    name: &'static str,
    chosen: &str,
    options: &[(&'static str, &str)],
) -> Markup {
    let opts: Markup = options
        .iter()
        .map(|(value, key)| {
            html!(
                "<option value=\"{value}\"{sel}>{}</option>",
                esc(&t(l, key)),
                sel = if *value == chosen { " selected" } else { "" },
                value = value,
            )
        })
        .collect::<Markup>();
    html!(
        "<p><label>{}<br><select name=\"{name}\">{opts}</select></label></p>",
        esc(&t(l, label_key)),
        name = name,
        opts = opts
    )
}

struct Values<'a> {
    accent: &'a str,
    theme: &'a str,
    density: &'a str,
    name: &'a str,
}

fn render(cx: &Ctx, status: StatusCode, notes: &Markup, v: &Values<'_>) -> Response {
    let l = cx.locale;
    let name_extra = html!(
        "maxlength=\"{NAME_MAX_CHARS}\" autocomplete=\"off\"",
        NAME_MAX_CHARS = NAME_MAX_CHARS
    );
    let inner = html!(
        "{}{}{}{}<p>{}</p>{}",
        field(
            l,
            "appearance.accent",
            "accent",
            "color",
            v.accent,
            "required"
        ),
        select(
            l,
            "appearance.theme",
            "theme",
            v.theme,
            &[
                ("auto", "appearance.theme.auto"),
                ("light", "appearance.theme.light"),
                ("dark", "appearance.theme.dark"),
            ],
        ),
        select(
            l,
            "appearance.density",
            "density",
            v.density,
            &[
                ("comfortable", "appearance.density.comfortable"),
                ("compact", "appearance.density.compact"),
            ],
        ),
        field(l, "appearance.name", "name", "text", v.name, &name_extra),
        esc(&t(l, "appearance.name.hint")),
        submit(l, "appearance.save"),
    );
    let body = html!(
        "<p>{}</p>{notes}{}",
        esc(&t(l, "appearance.intro")),
        form("/settings/appearance", &cx.csrf, &inner),
        notes = notes
    );
    page(l, status, "appearance.title", &nav(cx), &body)
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageAppearance, "appearance").await {
        return r;
    }
    let a = st.look.get();
    let notes = if q.contains_key("saved") {
        html!("<p>{}</p>", esc(&t(cx.locale, "appearance.saved")))
    } else {
        Markup::default()
    };
    render(
        &cx,
        StatusCode::OK,
        &notes,
        &Values {
            accent: a.accent(),
            theme: a.theme.as_str(),
            density: a.density.as_str(),
            name: a.name(),
        },
    )
}

#[derive(serde::Deserialize)]
pub struct AppearanceForm {
    accent: String,
    theme: String,
    density: String,
    #[serde(default)]
    name: String,
}

pub async fn post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<AppearanceForm>,
) -> Response {
    let who_ = match authorize(&st, &cx, Action::ManageAppearance, "appearance").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let new = match Appearance::new(&f.accent, &f.theme, &f.density, &f.name) {
        Ok(a) => a,
        Err(e) => {
            let notes = alert(cx.locale, e.key());
            let (theme, density) = (f.theme.as_str(), f.density.as_str());
            return render(
                &cx,
                StatusCode::UNPROCESSABLE_ENTITY,
                &notes,
                &Values {
                    accent: &f.accent,
                    theme: Theme::parse(theme).map_or("auto", Theme::as_str),
                    density: Density::parse(density).map_or("comfortable", Density::as_str),
                    name: &f.name,
                },
            );
        }
    };
    if let Err(e) = appearance::save(&st.pool, &new).await {
        return internal(cx.locale, format_args!("appearance not saved: {e}"));
    }
    audit(
        &st,
        who(who_),
        actions::APPEARANCE_SET,
        "appearance",
        Outcome::Success,
        serde_json::json!({
            "accent": new.accent(),
            "theme": new.theme.as_str(),
            "density": new.density.as_str(),
            "name": new.name(),
        }),
    )
    .await;
    st.look.set(new);
    redirect("/settings/appearance?saved=1")
}
