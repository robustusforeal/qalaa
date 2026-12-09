//! User management (Owner only) and invite acceptance (public, single use).

use std::time::Instant;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::auth::ratelimit::Acquire;
use qalaa_core::auth::token::{hash_token, new_token};
use qalaa_core::auth::{normalize_username, password};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::role::Role;
use qalaa_core::store::{self, InviteOutcome, Stage};
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::common::{audit, authorize, internal, nav, not_found, start_session, who, with_cookies};
use super::ctx::Ctx;
use super::html::{alert, esc, field, form, page, redirect, submit};
use super::state::AppState;

fn role_select(l: Locale, name: &str, current: Option<Role>) -> String {
    let opt = |r: Role| {
        let sel = if current == Some(r) { " selected" } else { "" };
        format!(
            "<option value=\"{}\"{sel}>{}</option>",
            r.as_str(),
            esc(&t(l, &format!("role.{}", r.as_str())))
        )
    };
    format!(
        "<select name=\"{name}\">{}{}</select>",
        opt(Role::Admin),
        opt(Role::Viewer)
    )
}

pub async fn users_get(State(st): State<AppState>, Extension(cx): Extension<Ctx>) -> Response {
    if let Err(r) = authorize(&st, &cx, Action::ManageUsers, "users").await {
        return r;
    }
    let l = cx.locale;
    let users = match store::list_users(&st.pool).await {
        Ok(u) => u,
        Err(e) => {
            tracing::error!("list users failed: {e}");
            return internal(l);
        }
    };
    let rows: String = users
        .iter()
        .map(|u| {
            let change = if u.role == Role::Owner {
                "-".to_owned()
            } else {
                form(
                    &format!("/users/{}/role", u.id),
                    &cx.csrf,
                    &format!(
                        "{}<button type=\"submit\">{}</button>",
                        role_select(l, "role", Some(u.role)),
                        esc(&t(l, "users.change_role"))
                    ),
                )
            };
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&u.username),
                esc(&t(l, &format!("role.{}", u.role.as_str()))),
                esc(&t(
                    l,
                    if u.totp_enrolled {
                        "users.factor_on"
                    } else {
                        "users.factor_off"
                    }
                )),
                change
            )
        })
        .collect();
    let invite = form(
        "/users/invite",
        &cx.csrf,
        &format!(
            "{}<button type=\"submit\">{}</button>",
            role_select(l, "role", None),
            esc(&t(l, "users.invite"))
        ),
    );
    let body = format!(
        "<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th></th></tr></thead><tbody>{rows}</tbody></table>\
         <h3>{}</h3><p>{}</p>{invite}",
        esc(&t(l, "login.username")),
        esc(&t(l, "users.col.role")),
        esc(&t(l, "users.col.factor")),
        esc(&t(l, "users.invite_title")),
        esc(&t(l, "users.invite_help")),
    );
    page(l, StatusCode::OK, "users.title", &nav(&cx), &body)
}

#[derive(Deserialize)]
pub struct RoleForm {
    role: String,
}

fn invitable(raw: &str) -> Option<Role> {
    Role::parse(raw).filter(|r| *r != Role::Owner)
}

pub async fn invite_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    headers: HeaderMap,
    Form(f): Form<RoleForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageUsers, "invites").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let Some(role) = invitable(&f.role) else {
        return page(
            l,
            StatusCode::UNPROCESSABLE_ENTITY,
            "users.title",
            &nav(&cx),
            &alert(l, "error.bad_request"),
        );
    };
    let Ok(token) = new_token() else {
        return internal(l);
    };
    if let Err(e) = store::create_invite(
        &st.pool,
        a.info.user_id,
        role,
        &hash_token(&token),
        st.cfg.invite_ttl.as_secs_f64(),
    )
    .await
    {
        tracing::error!("create invite failed: {e}");
        return internal(l);
    }
    // The token itself is never written to the audit log.
    audit(
        &st,
        who(a),
        actions::INVITE_CREATE,
        "invites",
        Outcome::Success,
        serde_json::json!({ "role": role.as_str() }),
    )
    .await;
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let scheme = if st.cfg.cookie_secure {
        "https"
    } else {
        "http"
    };
    let link = format!("{scheme}://{host}/invite/{token}");
    let body = format!(
        "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p><p><a href=\"/users\">{}</a></p>",
        esc(&t(l, "invite.created")),
        esc(&link),
        esc(&t(l, "invite.once")),
        esc(&t(l, "nav.users")),
    );
    page(l, StatusCode::OK, "users.invite_title", &nav(&cx), &body)
}

pub async fn role_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<RoleForm>,
) -> Response {
    let resource = format!("user:{id}");
    let a = match authorize(&st, &cx, Action::ManageUsers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(role) = invitable(&f.role) else {
        return page(
            cx.locale,
            StatusCode::UNPROCESSABLE_ENTITY,
            "users.title",
            &nav(&cx),
            &alert(cx.locale, "error.bad_request"),
        );
    };
    match store::set_role(&st.pool, id, role).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::ROLE_CHANGE,
                &resource,
                Outcome::Success,
                serde_json::json!({ "role": role.as_str() }),
            )
            .await;
            redirect("/users")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("set role failed: {e}");
            internal(cx.locale)
        }
    }
}

// ---- invite acceptance -------------------------------------------------------

#[derive(Deserialize)]
pub struct AcceptForm {
    username: String,
    password: String,
    confirm: String,
}

fn accept_page(cx: &Ctx, token: &str, status: StatusCode, error_key: Option<&str>) -> Response {
    let l = cx.locale;
    let inner = format!(
        "<p>{}</p>{}{}{}{}{}",
        esc(&t(l, "invite.intro")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field(
            l,
            "login.username",
            "username",
            "text",
            "",
            "required autocomplete=\"username\""
        ),
        field(
            l,
            "login.password",
            "password",
            "password",
            "",
            "required autocomplete=\"new-password\""
        ),
        field(
            l,
            "password.confirm",
            "confirm",
            "password",
            "",
            "required autocomplete=\"new-password\""
        ),
        submit(l, "invite.submit"),
    );
    page(
        l,
        status,
        "invite.title",
        &nav(cx),
        &form(&format!("/invite/{token}"), &cx.csrf, &inner),
    )
}

fn invalid_invite(l: Locale) -> Response {
    page(
        l,
        StatusCode::NOT_FOUND,
        "invite.title",
        "",
        &alert(l, "invite.invalid"),
    )
}

pub async fn accept_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(token): Path<String>,
) -> Response {
    match store::invite_is_valid(&st.pool, &hash_token(&token)).await {
        Ok(true) => accept_page(&cx, &token, StatusCode::OK, None),
        Ok(false) => invalid_invite(cx.locale),
        Err(e) => {
            tracing::error!("invite check failed: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn accept_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(token): Path<String>,
    Form(f): Form<AcceptForm>,
) -> Response {
    let key = format!("invite-ip:{}", cx.ip);
    if st.ip_limiter.is_blocked(&key, Instant::now()) {
        return accept_page(
            &cx,
            &token,
            StatusCode::TOO_MANY_REQUESTS,
            Some("login.too_many"),
        );
    }
    let Ok(username) = normalize_username(&f.username) else {
        return accept_page(
            &cx,
            &token,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("username.invalid"),
        );
    };
    if f.password != f.confirm {
        return accept_page(
            &cx,
            &token,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("password.mismatch"),
        );
    }
    let Ok(phc) = password::hash(&f.password) else {
        return accept_page(
            &cx,
            &token,
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("password.policy"),
        );
    };
    // Reserve before the token is checked; only a bad token keeps its slot.
    if st.ip_limiter.try_acquire(&key, Instant::now()) != Acquire::Allowed {
        return accept_page(
            &cx,
            &token,
            StatusCode::TOO_MANY_REQUESTS,
            Some("login.too_many"),
        );
    }
    match store::accept_invite(&st.pool, &hash_token(&token), &username, &phc).await {
        Ok(InviteOutcome::Created(id, role)) => {
            st.ip_limiter.refund(&key);
            audit(
                &st,
                Some((id, role)),
                actions::INVITE_ACCEPT,
                &format!("user:{id}"),
                Outcome::Success,
                serde_json::json!({ "role": role.as_str() }),
            )
            .await;
            match start_session(&st, id, Stage::Enrol, None).await {
                Ok(c) => with_cookies(redirect("/2fa/enrol"), &[c]),
                Err(()) => internal(cx.locale),
            }
        }
        Ok(InviteOutcome::Invalid) => {
            audit(
                &st,
                None,
                actions::INVITE_ACCEPT,
                "invites",
                Outcome::Failure,
                serde_json::json!({}),
            )
            .await;
            invalid_invite(cx.locale)
        }
        Ok(InviteOutcome::UsernameTaken) => {
            st.ip_limiter.refund(&key);
            accept_page(&cx, &token, StatusCode::CONFLICT, Some("username.taken"))
        }
        Err(e) => {
            st.ip_limiter.refund(&key);
            tracing::error!("accept invite failed: {e}");
            internal(cx.locale)
        }
    }
}
