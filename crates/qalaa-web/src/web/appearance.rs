//! The Owner's appearance page: accent color, theme, density and panel name. The saved
//! values are validated by `qalaa_core::appearance` and kept in memory for the page shell.

use std::collections::HashMap;
use std::sync::RwLock;

use axum::Form;
use axum::extract::{Extension, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::appearance::{self, Appearance, Density, NAME_MAX_CHARS, Theme};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};

use super::actions;
use super::common::{audit, authorize, internal, nav, who};
use super::ctx::Ctx;
use super::html::{alert, esc, field, form, page, redirect, submit};
use super::state::AppState;

static CURRENT: RwLock<Option<Appearance>> = RwLock::new(None);

/// The appearance every page is drawn with. The defaults until `load` has run.
pub fn current() -> Appearance {
    CURRENT
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_default()
}

fn remember(a: Appearance) {
    *CURRENT
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(a);
}

/// Reads the saved appearance. Call once at start, after migrations.
pub async fn load(pool: &sqlx::PgPool) -> Result<(), sqlx::Error> {
    remember(appearance::load(pool).await?);
    Ok(())
}

fn select(
    l: Locale,
    label_key: &str,
    name: &str,
    chosen: &str,
    options: &[(&str, &str)],
) -> String {
    let opts: String = options
        .iter()
        .map(|(value, key)| {
            format!(
                "<option value=\"{value}\"{sel}>{}</option>",
                esc(&t(l, key)),
                sel = if *value == chosen { " selected" } else { "" },
            )
        })
        .collect();
    format!(
        "<p><label>{}<br><select name=\"{name}\">{opts}</select></label></p>",
        esc(&t(l, label_key))
    )
}

struct Values<'a> {
    accent: &'a str,
    theme: &'a str,
    density: &'a str,
    name: &'a str,
}

fn render(cx: &Ctx, status: StatusCode, notes: &str, v: &Values<'_>) -> Response {
    let l = cx.locale;
    let name_extra = format!("maxlength=\"{NAME_MAX_CHARS}\" autocomplete=\"off\"");
    let inner = format!(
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
    let body = format!(
        "<p>{}</p>{notes}{}",
        esc(&t(l, "appearance.intro")),
        form("/settings/appearance", &cx.csrf, &inner)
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
    let a = current();
    let notes = if q.contains_key("saved") {
        format!("<p>{}</p>", esc(&t(cx.locale, "appearance.saved")))
    } else {
        String::new()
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
        tracing::error!("appearance not saved: {e}");
        return internal(cx.locale);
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
    remember(new);
    redirect("/settings/appearance?saved=1")
}
