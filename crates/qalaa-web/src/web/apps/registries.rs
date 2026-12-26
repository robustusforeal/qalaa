//! Registry credentials for the builder. An image repository such as
//! `registry.example/web` is pushed to the registry named by its first segment, and the
//! builder logs in with the credentials saved here for that host. The password is sealed
//! on save and never shown again. A registry with no user needs no login (the plain
//! `registry:2` image, see docs/builds.md).

use crate::html;
use crate::web::markup::Markup;
use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::build::store::{self as builds, NewRegistry};
use qalaa_core::build::{parse_registry_host, validate_registry_password, validate_registry_user};
use qalaa_core::i18n::t;
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::confirm;
use crate::web::ctx::Ctx;
use crate::web::html::{
    alert, anchored, empty_state, err_if, esc, field_err, form, form_l, named, page, redirect,
    submit, submit_danger,
};
use crate::web::state::AppState;

#[derive(Deserialize)]
pub struct AddForm {
    host: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

struct Valid {
    host: String,
    login: Option<(String, String)>,
}

/// User and password go together: both, or neither.
fn validate(f: &AddForm) -> Result<Valid, &'static str> {
    let host = parse_registry_host(&f.host)?;
    let login = match (f.username.trim(), f.password.as_str()) {
        ("", "") => None,
        (u, p) => {
            validate_registry_user(u)?;
            validate_registry_password(p)?;
            Some((u.to_owned(), p.to_owned()))
        }
    };
    Ok(Valid { host, login })
}

async fn render(
    st: &AppState,
    cx: &Ctx,
    can_manage: bool,
    status: StatusCode,
    error_key: Option<&str>,
    host: &str,
) -> Response {
    let l = cx.locale;
    let list = match builds::list_registries(&st.pool).await {
        Ok(v) => v,
        Err(e) => {
            return internal(l, format_args!("list registries failed: {e}"));
        }
    };
    let mut body = Markup::default();
    if let Some(k) = error_key {
        body.push(alert(l, k));
    }
    body.push(html!("<p>{}</p>", esc(&t(l, "registries.intro"))));
    if list.is_empty() {
        body.push(&if can_manage {
            empty_state(
                l,
                "registries.empty_title",
                "registries.empty",
                "#add-registry",
                "registries.add",
            )
        } else {
            html!("<p>{}</p>", esc(&t(l, "registries.empty")))
        });
    } else {
        let rows: Markup = list
            .iter()
            .map(|r| {
                let remove = if can_manage {
                    form(
                        &format!("/registries/{}/delete", r.id),
                        &cx.csrf,
                        &named(submit_danger(l, "registries.remove"), &r.host),
                    )
                } else {
                    Markup::default()
                };
                html!(
                    "<tr><td class=\"mono\">{}</td><td>{}</td><td>{remove}</td></tr>",
                    esc(&r.host),
                    r.username.as_deref().map_or_else(|| html!("-"), esc),
                    remove = remove,
                )
            })
            .collect::<Markup>();
        body.push(html!(
            "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>",
            esc(&t(l, "registries.col.host")),
            esc(&t(l, "registries.col.user")), rows = rows,
        ));
    }
    if can_manage {
        let inner = html!(
            "{}{}{}{}",
            field_err(
                l,
                "registries.field.host",
                "host",
                "text",
                host,
                "required maxlength=\"260\" dir=\"ltr\"",
                err_if(
                    error_key,
                    &["registries.invalid.host", "registries.invalid.duplicate"]
                )
            ),
            field_err(
                l,
                "registries.field.user",
                "username",
                "text",
                "",
                "maxlength=\"256\" dir=\"ltr\" autocomplete=\"off\"",
                err_if(error_key, &["registries.invalid.user"])
            ),
            field_err(
                l,
                "registries.field.password",
                "password",
                "password",
                "",
                "maxlength=\"1024\" dir=\"ltr\" autocomplete=\"new-password\"",
                err_if(error_key, &["registries.invalid.password"])
            ),
            submit(l, "registries.add"),
        );
        body.push(anchored(
            "add-registry",
            &html!(
                "<h2>{}</h2>{}",
                esc(&t(l, "registries.add")),
                form_l(l, "/registries", &cx.csrf, &inner)
            ),
        ));
    }
    page(l, status, "registries.title", &nav(cx), &body)
}

pub async fn list_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    let a = match authorize(&st, &cx, Action::ViewApps, "registries").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let can_manage = policy::allowed(a.info.role, Action::ManageApps);
    render(&st, &cx, can_manage, StatusCode::OK, None, "").await
}

pub async fn add_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<AddForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageApps, "registries").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let v = match validate(&f) {
        Ok(v) => v,
        Err(k) => {
            return render(
                &st,
                &cx,
                true,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(k),
                &f.host,
            )
            .await;
        }
    };
    let id = Uuid::new_v4();
    let new = NewRegistry {
        id,
        host: &v.host,
        login: v.login.as_ref().map(|(u, p)| (u.as_str(), p.as_str())),
    };
    match builds::add_registry(&st.pool, &st.vault, &new).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::REGISTRY_ADD,
                &format!("registry:{id}"),
                Outcome::Success,
                serde_json::json!({ "host": v.host, "login": v.login.is_some() }),
            )
            .await;
            redirect("/registries")
        }
        Ok(false) => {
            render(
                &st,
                &cx,
                true,
                StatusCode::CONFLICT,
                Some("registries.invalid.duplicate"),
                &f.host,
            )
            .await
        }
        Err(e) => internal(cx.locale, format_args!("add registry failed: {e}")),
    }
}

pub async fn delete_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("registry:{id}");
    let a = match authorize(&st, &cx, Action::ManageApps, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let registries = match builds::list_registries(&st.pool).await {
        Ok(v) => v,
        Err(e) => {
            return internal(cx.locale, format_args!("registries not read: {e}"));
        }
    };
    let Some(registry) = registries.into_iter().find(|r| r.id == id) else {
        return not_found(cx.locale);
    };
    if let Some(r) = confirm::ask(
        &cx,
        "registries.remove",
        &registry.host,
        "confirm.registry",
        "/registries",
        &[],
    ) {
        return r;
    }
    match builds::remove_registry(&st.pool, id).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::REGISTRY_REMOVE,
                &resource,
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/registries")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("remove registry failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form_of(host: &str, user: &str, pass: &str) -> AddForm {
        AddForm {
            host: host.into(),
            username: user.into(),
            password: pass.into(),
        }
    }

    #[test]
    fn a_registry_needs_a_valid_host_and_both_or_neither_of_user_and_password() {
        assert!(
            validate(&form_of("GHCR.io", "robot", "pw"))
                .ok()
                .unwrap()
                .login
                .is_some()
        );
        assert!(
            validate(&form_of("localhost:5000", "", ""))
                .ok()
                .unwrap()
                .login
                .is_none()
        );
        assert_eq!(
            validate(&form_of("a/b", "", "")).err(),
            Some("registries.invalid.host")
        );
        assert_eq!(
            validate(&form_of("x1.io", "robot", "")).err(),
            Some("registries.invalid.password")
        );
        assert_eq!(
            validate(&form_of("x1.io", "", "pw")).err(),
            Some("registries.invalid.user")
        );
        assert_eq!(
            validate(&form_of("x1.io", "ro\nbot", "pw")).err(),
            Some("registries.invalid.user")
        );
    }
}
