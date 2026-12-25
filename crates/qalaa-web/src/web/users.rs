//! User management (Owner only) and invite acceptance (public, single use).

use std::time::Instant;

use axum::Form;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use lettre::message::Mailbox;
use qalaa_core::apps;
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::auth::ratelimit::Acquire;
use qalaa_core::auth::scope::AppScope;
use qalaa_core::auth::token::{hash_token, new_token};
use qalaa_core::auth::{normalize_username, password};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::role::Role;
use qalaa_core::store::{self, InviteOutcome, Stage};
use qalaa_core::terminal::{self, Deny};
use serde::Deserialize;
use uuid::Uuid;

use super::actions;
use super::alerts::{compose_invite, one_line, parse_recipient};
use super::common::{
    audit, authorize, forbidden, internal, nav, not_found, start_session, who, with_cookies,
};
use super::confirm;
use super::ctx::{Authed, Ctx};
use super::html::{
    alert, err_if, esc, field_err, form, named, page, redirect, required_note, submit,
};
use super::state::AppState;

/// `of` names the user of a row select; the invite select is named by its visible label.
fn role_select(l: Locale, name: &str, current: Option<Role>, of: Option<&str>) -> String {
    let opt = |r: Role| {
        let sel = if current == Some(r) { " selected" } else { "" };
        format!(
            "<option value=\"{}\"{sel}>{}</option>",
            r.as_str(),
            esc(&t(l, &format!("role.{}", r.as_str())))
        )
    };
    let label = of.map_or_else(String::new, |user| {
        format!(
            " aria-label=\"{} {}\"",
            esc(&t(l, "users.col.role")),
            esc(user)
        )
    });
    format!(
        "<select name=\"{name}\"{label}>{}{}</select>",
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
                let (switch_path, switch_label) = if u.disabled {
                    ("enable", "users.enable")
                } else {
                    ("disable", "users.disable")
                };
                format!(
                    "{}{}{}{}",
                    form(
                        &format!("/users/{}/role", u.id),
                        &cx.csrf,
                        &format!(
                            "{}{}",
                            role_select(l, "role", Some(u.role), Some(&u.username)),
                            named(
                                format!(
                                    "<button type=\"submit\">{}</button>",
                                    esc(&t(l, "users.change_role"))
                                ),
                                &u.username
                            )
                        ),
                    ),
                    form(
                        &format!("/users/{}/{switch_path}", u.id),
                        &cx.csrf,
                        &named(submit(l, switch_label), &u.username),
                    ),
                    form(
                        &format!("/users/{}/reset-2fa", u.id),
                        &cx.csrf,
                        &named(submit(l, "users.reset_2fa"), &u.username),
                    ),
                    form(
                        &format!("/users/{}/reset-password", u.id),
                        &cx.csrf,
                        &named(submit(l, "users.reset_password"), &u.username),
                    ),
                )
            };
            let status = if u.disabled {
                "users.status_disabled"
            } else {
                "users.status_active"
            };
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&u.username),
                email_cell(&cx, u),
                esc(&t(l, &format!("role.{}", u.role.as_str()))),
                esc(&t(
                    l,
                    if u.totp_enrolled {
                        "users.factor_on"
                    } else {
                        "users.factor_off"
                    }
                )),
                apps_cell(l, u),
                esc(&t(l, status)),
                change
            )
        })
        .collect();
    let pending = match store::list_pending_invites(&st.pool).await {
        Ok(v) => pending_invites(&cx, &v),
        Err(e) => {
            tracing::error!("list invites failed: {e}");
            return internal(l);
        }
    };
    // Only offered when the panel can send mail. Without SMTP settings the form is as before.
    let mail_field = if st.alerts.enabled() {
        format!(
            "<p><label>{}<br><input type=\"email\" id=\"invite-email\" name=\"email\" maxlength=\"254\" dir=\"ltr\" \
             autocomplete=\"off\"></label></p>",
            esc(&t(l, "users.invite_email"))
        )
    } else {
        String::new()
    };
    let invite = form(
        "/users/invite",
        &cx.csrf,
        &format!(
            "{mail_field}<p><label>{}<br>{}</label></p><button type=\"submit\">{}</button>",
            esc(&t(l, "users.col.role")),
            role_select(l, "role", None, None),
            esc(&t(l, "users.invite"))
        ),
    );
    let body = format!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table><p>{}</p>\
         <h2>{}</h2><p>{}</p>{invite}{pending}",
        esc(&t(l, "login.username")),
        esc(&t(l, "users.col.email")),
        esc(&t(l, "users.col.role")),
        esc(&t(l, "users.col.factor")),
        esc(&t(l, "users.col.apps")),
        esc(&t(l, "users.col.status")),
        esc(&t(l, "users.email_help")),
        esc(&t(l, "users.invite_title")),
        esc(&t(l, "users.invite_help")),
    );
    page(l, StatusCode::OK, "users.title", &nav(&cx), &body)
}

/// The invite links that still work, each with a button that cancels it.
fn pending_invites(cx: &Ctx, invites: &[store::PendingInvite]) -> String {
    let l = cx.locale;
    if invites.is_empty() {
        return String::new();
    }
    let rows: String = invites
        .iter()
        .map(|i| {
            format!(
                "<tr><td>{}</td><td>{}</td><td dir=\"ltr\">{}</td><td>{}</td></tr>",
                esc(&t(l, &format!("role.{}", i.role.as_str()))),
                esc(&i.created_by),
                esc(&super::monitoring::utc_text(i.expires_at)),
                form(
                    &format!("/users/invites/{}/revoke", i.id),
                    &cx.csrf,
                    &submit(l, "users.invite_revoke"),
                ),
            )
        })
        .collect();
    format!(
        "<h3>{}</h3><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th></th></tr></thead>\
         <tbody>{rows}</tbody></table>",
        esc(&t(l, "users.invite_pending")),
        esc(&t(l, "users.col.role")),
        esc(&t(l, "users.invite_by")),
        esc(&t(l, "users.invite_expires")),
    )
}

/// Cancels an unused invite. Owner only.
pub async fn invite_revoke_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("invite:{id}");
    let a = match authorize(&st, &cx, Action::ManageUsers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match store::revoke_invite(&st.pool, id).await {
        Ok(Some(role)) => {
            audit(
                &st,
                who(a),
                actions::INVITE_REVOKE,
                &resource,
                Outcome::Success,
                serde_json::json!({ "role": role.as_str() }),
            )
            .await;
            redirect("/users")
        }
        // Already used, already revoked or never existed.
        Ok(None) => not_found(cx.locale),
        Err(e) => {
            tracing::error!("revoke invite failed: {e}");
            internal(cx.locale)
        }
    }
}

/// The address that links the account to the company sign-in, with a form to change it.
/// The Owner stays a local account, so it has none.
fn email_cell(cx: &Ctx, u: &store::UserListItem) -> String {
    if u.role == Role::Owner {
        return "-".to_owned();
    }
    let l = cx.locale;
    form(
        &format!("/users/{}/email", u.id),
        &cx.csrf,
        &format!(
            "<input type=\"email\" name=\"email\" value=\"{}\" maxlength=\"254\" dir=\"ltr\" \
             aria-label=\"{} {}\" autocomplete=\"off\">{}",
            esc(u.email.as_deref().unwrap_or("")),
            esc(&t(l, "users.col.email")),
            esc(&u.username),
            named(
                format!(
                    "<button type=\"submit\">{}</button>",
                    esc(&t(l, "users.email_save"))
                ),
                &u.username
            )
        ),
    )
}

#[derive(Deserialize)]
pub struct EmailForm {
    #[serde(default)]
    email: String,
}

/// Sets or clears the address of a non-owner user. Empty clears it. Owner only.
pub async fn email_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(f): Form<EmailForm>,
) -> Response {
    let resource = format!("user:{id}");
    let a = match authorize(&st, &cx, Action::ManageUsers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let raw = f.email.trim();
    let email = if raw.is_empty() {
        None
    } else {
        match qalaa_core::oidc::rules::normalize_email(raw) {
            Some(e) => Some(e),
            None => {
                return page(
                    l,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "users.title",
                    &nav(&cx),
                    &alert(l, "users.email_err"),
                );
            }
        }
    };
    match qalaa_core::oidc::store::set_user_email(&st.pool, id, email.as_deref()).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::USER_EMAIL_SET,
                &resource,
                Outcome::Success,
                serde_json::json!({ "set": email.is_some() }),
            )
            .await;
            redirect("/users")
        }
        // No such user, the Owner, or an address another user already has.
        Ok(false) => page(
            l,
            StatusCode::CONFLICT,
            "users.title",
            &nav(&cx),
            &alert(l, "users.email_err"),
        ),
        Err(e) => {
            tracing::error!("set email failed: {e}");
            internal(l)
        }
    }
}

/// "All apps", or "Limited (n)" with a link to the page that changes it. The Owner has no
/// limit and no link.
fn apps_cell(l: Locale, u: &store::UserListItem) -> String {
    if u.role == Role::Owner {
        return esc(&t(l, "users.apps_all"));
    }
    let state = match u.scope.ids() {
        None => t(l, "users.apps_all"),
        Some(ids) => format!("{} ({})", t(l, "users.apps_limited"), ids.len()),
    };
    format!(
        "{} <a href=\"/users/{}/apps\">{}</a>",
        esc(&state),
        u.id,
        esc(&t(l, "users.apps_edit"))
    )
}

#[derive(Deserialize)]
pub struct RoleForm {
    role: String,
}

/// The checkbox list of apps for one user. Owner only.
pub async fn apps_get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("user:{id}");
    if let Err(r) = authorize(&st, &cx, Action::ManageUsers, &resource).await {
        return r;
    }
    let l = cx.locale;
    let (users, all) =
        match tokio::try_join!(store::list_users(&st.pool), apps::list_apps(&st.pool)) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("user apps page failed: {e}");
                return internal(l);
            }
        };
    let Some(user) = users.iter().find(|u| u.id == id && u.role != Role::Owner) else {
        return not_found(l);
    };
    let boxes: String = all
        .iter()
        .map(|a| {
            let on = if user.scope.allows(a.id) {
                " checked"
            } else {
                ""
            };
            format!(
                "<p><label><input type=\"checkbox\" name=\"app\" value=\"{}\"{on}> {}</label></p>",
                a.id,
                esc(&a.name)
            )
        })
        .collect();
    let on = if user.scope.is_limited() {
        " checked"
    } else {
        ""
    };
    let inner = format!(
        "<p>{}</p><p><label><input type=\"checkbox\" name=\"limit\" value=\"1\"{on}> {}</label></p>{boxes}\
         <button type=\"submit\">{}</button>",
        esc(&t(l, "users.apps_help")),
        esc(&t(l, "users.apps_limit_label")),
        esc(&t(l, "users.apps_save")),
    );
    let body = format!(
        "<h2>{}: {}</h2>{}",
        esc(&t(l, "users.apps_title")),
        esc(&user.username),
        form(&format!("/users/{id}/apps"), &cx.csrf, &inner)
    );
    page(l, StatusCode::OK, "users.apps_title", &nav(&cx), &body)
}

/// Saves the limit. Unticked "limit" lifts it; ticked limits the user to the ticked apps
/// that exist (none ticked means no app at all). The user's sessions end, so the new limit
/// applies at once, and the change is audited.
pub async fn apps_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    let resource = format!("user:{id}");
    let a = match authorize(&st, &cx, Action::ManageUsers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let limited = fields.iter().any(|(k, v)| k == "limit" && v == "1");
    let mut chosen = Vec::new();
    for (_, v) in fields.iter().filter(|(k, _)| k == "app") {
        match Uuid::parse_str(v) {
            Ok(app) => chosen.push(app),
            Err(_) => {
                return page(
                    l,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "users.title",
                    &nav(&cx),
                    &alert(l, "error.bad_request"),
                );
            }
        }
    }
    let scope = if limited {
        // Only apps that exist: an id made up in the form grants nothing.
        let known = match apps::list_apps(&st.pool).await {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("user apps save failed: {e}");
                return internal(l);
            }
        };
        let keep = known
            .iter()
            .map(|a| a.id)
            .filter(|i| chosen.contains(i))
            .collect();
        AppScope::Only(keep)
    } else {
        AppScope::Unlimited
    };
    match store::set_app_scope(&st.pool, id, &scope).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::USER_APPS_CHANGE,
                &resource,
                Outcome::Success,
                serde_json::json!({ "limited": scope.is_limited(), "apps": scope.ids() }),
            )
            .await;
            redirect("/users")
        }
        Ok(false) => not_found(l),
        Err(e) => {
            tracing::error!("set app scope failed: {e}");
            internal(l)
        }
    }
}

fn invitable(raw: &str) -> Option<Role> {
    Role::parse(raw).filter(|r| *r != Role::Owner)
}

/// The invite form. `email` is only read when the panel can send mail.
#[derive(Deserialize)]
pub struct InviteForm {
    role: String,
    #[serde(default)]
    email: String,
}

fn invite_error(cx: &Ctx, status: StatusCode, key: &str) -> Response {
    let l = cx.locale;
    page(l, status, "users.title", &nav(cx), &alert(l, key))
}

/// UTC text of the moment an invite made now stops working.
fn expiry_text(ttl: std::time::Duration) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    super::monitoring::utc_text(i64::try_from(now + ttl.as_secs()).unwrap_or(0))
}

/// Mails the link to the invited address only, audits the result and returns the line to
/// show. The link is never logged or audited. A failure leaves the invite valid.
async fn send_invite_mail(
    st: &AppState,
    l: Locale,
    a: &Authed,
    role: Role,
    to: &Mailbox,
    link: &str,
) -> String {
    let mail = compose_invite(link, &expiry_text(st.cfg.invite_ttl));
    let address = to.email.to_string();
    match st.alerts.send_to(to, &mail).await {
        Ok(()) => {
            audit(
                st,
                who(a),
                actions::INVITE_MAIL_SENT,
                "invites",
                Outcome::Success,
                serde_json::json!({ "role": role.as_str(), "to": address }),
            )
            .await;
            format!("<p>{}</p>", esc(&t(l, "invite.mail_sent")))
        }
        Err((kind, e)) => {
            let reference: String = Uuid::new_v4()
                .simple()
                .to_string()
                .chars()
                .take(8)
                .collect();
            let reason = one_line(&e, 200);
            tracing::error!("invite mail failed (reference {reference}): {reason}");
            audit(
                st,
                who(a),
                actions::INVITE_MAIL_FAILED,
                "invites",
                Outcome::Failure,
                serde_json::json!({
                    "role": role.as_str(),
                    "to": address,
                    "reference": reference,
                    "reason": reason,
                    "category": kind.key(),
                }),
            )
            .await;
            format!(
                "<p role=\"alert\" class=\"err\">{} {} {} <code>{}</code></p>",
                esc(&t(l, "invite.mail_failed")),
                esc(&t(l, kind.key())),
                esc(&t(l, "invite.mail_ref")),
                esc(&reference)
            )
        }
    }
}

pub async fn invite_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    headers: HeaderMap,
    Form(f): Form<InviteForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageUsers, "invites").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    let Some(role) = invitable(&f.role) else {
        return invite_error(&cx, StatusCode::UNPROCESSABLE_ENTITY, "error.bad_request");
    };
    // Checked before the invite exists, so a bad address or a spent allowance creates nothing.
    // Without SMTP settings the field is ignored and nothing changes.
    let mut recipient = None;
    if st.alerts.enabled() && !f.email.trim().is_empty() {
        let Some(to) = parse_recipient(&f.email) else {
            return invite_error(&cx, StatusCode::UNPROCESSABLE_ENTITY, "invite.mail_bad");
        };
        let key = a.info.user_id.to_string();
        if st.invite_mail_limiter.try_acquire(&key, Instant::now()) != Acquire::Allowed {
            return invite_error(&cx, StatusCode::TOO_MANY_REQUESTS, "invite.mail_limited");
        }
        recipient = Some(to);
    }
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
    let mail_line = match &recipient {
        Some(to) => send_invite_mail(&st, l, a, role, to, &link).await,
        None => String::new(),
    };
    let body = format!(
        "<p>{}</p><p><code dir=\"ltr\">{}</code></p>{mail_line}<p>{}</p><p><a href=\"/users\">{}</a></p>",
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

/// Switches a user off (ends sessions, revokes API tokens) or on again. Owner only. The Owner
/// account is refused, so the panel always keeps someone who can sign in.
async fn set_disabled(st: AppState, cx: Ctx, id: Uuid, disabled: bool) -> Response {
    let resource = format!("user:{id}");
    let a = match authorize(&st, &cx, Action::ManageUsers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if disabled {
        let user = match store::find_user(&st.pool, id).await {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("user not read: {e}");
                return internal(cx.locale);
            }
        };
        // The Owner and a missing user are refused below; there is nothing to confirm.
        if let Some(u) = user.filter(|u| u.role != Role::Owner)
            && let Some(r) = confirm::ask(
                &cx,
                "users.disable",
                &u.username,
                "confirm.disable_user",
                "/users",
                &[],
            )
        {
            return r;
        }
    }
    match store::set_user_disabled(&st.pool, id, disabled).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                if disabled {
                    actions::USER_DISABLE
                } else {
                    actions::USER_ENABLE
                },
                &resource,
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/users")
        }
        // No such user, or the Owner.
        Ok(false) => page(
            cx.locale,
            StatusCode::CONFLICT,
            "users.title",
            &nav(&cx),
            &alert(cx.locale, "users.status_err"),
        ),
        Err(e) => {
            tracing::error!("set user disabled failed: {e}");
            internal(cx.locale)
        }
    }
}

pub async fn disable_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    set_disabled(st, cx, id, true).await
}

pub async fn enable_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    set_disabled(st, cx, id, false).await
}

/// Clears a user's second factor and sessions and shows a one-time recovery token for the
/// Owner to hand over (the same token `/recover` takes after a host-side reset). Owner only,
/// and only within five minutes of the Owner proving who they are again. An Owner account
/// is refused here, so the Owner cannot reset their own factor from the panel.
pub async fn reset_2fa_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("user:{id}");
    let a = match authorize(&st, &cx, Action::ManageUsers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    if let Some(r) = not_just_confirmed(&st, &cx, a).await {
        return r;
    }
    let user = match store::find_user(&st.pool, id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("user not read: {e}");
            return internal(cx.locale);
        }
    };
    if let Some(u) = user.filter(|u| u.role != Role::Owner)
        && let Some(r) = confirm::ask(
            &cx,
            "users.reset_2fa",
            &u.username,
            "confirm.reset_2fa",
            "/users",
            &[],
        )
    {
        return r;
    }
    let Ok(token) = new_token() else {
        return internal(l);
    };
    let done = store::reset_second_factor_by_owner(
        &st.pool,
        a.info.user_id,
        id,
        &hash_token(&token),
        super::auth::RECOVERY_TTL_SECS,
        actions::USER_2FA_RESET,
    )
    .await;
    match done {
        // The token itself is never written to the audit log.
        Ok(Some(_)) => {
            let body = format!(
                "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p><p><a href=\"/users\">{}</a></p>",
                esc(&t(l, "users.reset_done")),
                esc(&token),
                esc(&t(l, "users.reset_use")),
                esc(&t(l, "nav.users")),
            );
            page(l, StatusCode::OK, "users.reset_title", &nav(&cx), &body)
        }
        // No such user, or an Owner account.
        Ok(None) => page(
            l,
            StatusCode::CONFLICT,
            "users.title",
            &nav(&cx),
            &alert(l, "users.reset_err"),
        ),
        Err(e) => {
            tracing::error!("owner 2fa reset failed: {e}");
            internal(l)
        }
    }
}

/// The re-authentication page, unless this session proved who it is in the last five minutes.
async fn not_just_confirmed(st: &AppState, cx: &Ctx, a: &Authed) -> Option<Response> {
    match store::reauth_age_secs(&st.pool, &a.id_hash).await {
        Ok(age) => match terminal::guard(a.info.role, age) {
            Ok(()) => None,
            Err(Deny::NotOwner) => Some(forbidden(cx.locale)),
            Err(Deny::NeedReauth) => Some(super::terminal::reauth_page(
                cx,
                "/users",
                None,
                StatusCode::OK,
            )),
        },
        Err(e) => {
            tracing::error!("re-authentication age not read: {e}");
            Some(internal(cx.locale))
        }
    }
}

/// Shows a one-time password reset token for the Owner to hand over. Same conditions as
/// `reset_2fa_post`. The user's password, sessions and tokens change only when it is used.
pub async fn reset_password_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let resource = format!("user:{id}");
    let a = match authorize(&st, &cx, Action::ManageUsers, &resource).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let l = cx.locale;
    if let Some(r) = not_just_confirmed(&st, &cx, a).await {
        return r;
    }
    let user = match store::find_user(&st.pool, id).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("user not read: {e}");
            return internal(l);
        }
    };
    if let Some(u) = user.filter(|u| u.role != Role::Owner)
        && let Some(r) = confirm::ask(
            &cx,
            "users.reset_password",
            &u.username,
            "confirm.reset_password",
            "/users",
            &[],
        )
    {
        return r;
    }
    let Ok(token) = new_token() else {
        return internal(l);
    };
    let done = store::issue_password_reset(
        &st.pool,
        id,
        Some(a.info.user_id),
        &hash_token(&token),
        super::password_change::RESET_TTL_SECS,
        actions::PASSWORD_RESET,
    )
    .await;
    match done {
        Ok(Some(_)) => {
            let body = format!(
                "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p><p><a href=\"/users\">{}</a></p>",
                esc(&t(l, "users.password_done")),
                esc(&token),
                esc(&t(l, "users.password_use")),
                esc(&t(l, "nav.users")),
            );
            page(l, StatusCode::OK, "users.reset_password", &nav(&cx), &body)
        }
        Ok(None) => page(
            l,
            StatusCode::CONFLICT,
            "users.title",
            &nav(&cx),
            &alert(l, "users.password_err"),
        ),
        Err(e) => {
            tracing::error!("owner password reset failed: {e}");
            internal(l)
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
        "<p>{}</p>{}{}{}{}{}{}",
        esc(&t(l, "invite.intro")),
        required_note(l),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field_err(
            l,
            "login.username",
            "username",
            "text",
            "",
            "required autocomplete=\"username\"",
            err_if(error_key, &["username.invalid", "username.taken"])
        ),
        field_err(
            l,
            "login.password",
            "password",
            "password",
            "",
            "required autocomplete=\"new-password\"",
            err_if(error_key, &["password.policy"])
        ),
        field_err(
            l,
            "password.confirm",
            "confirm",
            "password",
            "",
            "required autocomplete=\"new-password\"",
            err_if(error_key, &["password.mismatch"])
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
                serde_json::json!({ "role": role.as_str(), "ip": cx.ip }),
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
                serde_json::json!({ "ip": cx.ip }),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_can_grant_admin_and_viewer_only() {
        assert_eq!(invitable("admin"), Some(Role::Admin));
        assert_eq!(invitable("viewer"), Some(Role::Viewer));
    }

    #[test]
    fn invite_can_never_grant_owner() {
        assert_eq!(invitable("owner"), None);
        assert_eq!(invitable("OWNER"), None);
        assert_eq!(invitable("Owner"), None);
    }

    #[test]
    fn invite_refuses_blank_and_unknown_roles() {
        for raw in ["", " ", " admin", "admin ", "Admin", "root", "superuser"] {
            assert_eq!(invitable(raw), None, "{raw:?}");
        }
    }
}
