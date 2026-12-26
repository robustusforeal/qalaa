//! The API tokens page: create (shown once), list and revoke. The Owner sees every token,
//! an Admin only their own. A token never has a higher role than the person creating it.

use crate::html;
use crate::web::markup::Markup;
use std::collections::HashMap;

use axum::Form;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use qalaa_core::api_token::{self, EXPIRY_DAYS, TokenItem};
use qalaa_core::audit::Outcome;
use qalaa_core::auth::policy::Action;
use qalaa_core::i18n::{Locale, t};
use qalaa_core::role::Role;
use serde::Deserialize;
use uuid::Uuid;

use crate::web::actions;
use crate::web::common::{audit, authorize, internal, nav, not_found, who};
use crate::web::confirm;
use crate::web::ctx::Ctx;
use crate::web::html::{
    alert, anchored, empty_state, esc, field, form, form_l, page, redirect, submit, submit_danger,
    time,
};
use crate::web::state::AppState;

const NAME_MAX_CHARS: usize = 64;

/// The roles a creator may hand to a token, highest first.
fn grantable(creator: Role) -> Vec<Role> {
    [Role::Owner, Role::Admin, Role::Viewer]
        .into_iter()
        .filter(|r| api_token::may_grant(creator, *r))
        .collect()
}

fn valid_name(raw: &str) -> Option<&str> {
    let n = raw.trim();
    (!n.is_empty() && n.chars().count() <= NAME_MAX_CHARS && !n.chars().any(char::is_control))
        .then_some(n)
}

/// `Some(None)`: no expiry. `Some(Some(days))`: one of the offered durations. `None`: refused.
fn parse_expiry(raw: &str) -> Option<Option<i32>> {
    let raw = raw.trim();
    if raw.is_empty() || raw == "never" {
        return Some(None);
    }
    raw.parse::<i32>()
        .ok()
        .filter(|d| EXPIRY_DAYS.contains(d))
        .map(Some)
}

fn create_form(cx: &Ctx, creator: Role) -> Markup {
    let l = cx.locale;
    let roles: Markup = grantable(creator)
        .iter()
        .map(|r| {
            html!(
                "<option value=\"{}\">{}</option>",
                r.as_str(),
                esc(&t(l, &format!("role.{}", r.as_str())))
            )
        })
        .collect::<Markup>();
    let expiry = html!(
        "<option value=\"never\">{}</option><option value=\"30\">{}</option>\
         <option value=\"90\">{}</option><option value=\"365\">{}</option>",
        esc(&t(l, "tokens.expiry.never")),
        esc(&t(l, "tokens.expiry.month")),
        esc(&t(l, "tokens.expiry.quarter")),
        esc(&t(l, "tokens.expiry.year")),
    );
    let inner = html!(
        "{}<p><label>{}<br><select name=\"role\">{roles}</select></label></p>\
         <p><label>{}<br><select name=\"expires\">{expiry}</select></label></p>{}",
        field(
            l,
            "tokens.name",
            "name",
            "text",
            "",
            html!(
                "required maxlength=\"{NAME_MAX_CHARS}\" autocomplete=\"off\"",
                NAME_MAX_CHARS = NAME_MAX_CHARS
            )
        ),
        esc(&t(l, "tokens.role")),
        esc(&t(l, "tokens.expiry")),
        submit(l, "tokens.create"),
        roles = roles,
        expiry = expiry,
    );
    anchored(
        "create-token",
        &html!(
            "<h2>{}</h2>{}",
            esc(&t(l, "tokens.create.title")),
            form_l(l, "/settings/tokens", &cx.csrf, &inner)
        ),
    )
}

fn row(l: Locale, cx: &Ctx, item: &TokenItem) -> Markup {
    let revoke = form(
        &format!("/settings/tokens/{}/revoke", item.id),
        &cx.csrf,
        &submit_danger(l, "tokens.revoke"),
    );
    html!(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}&hellip;{}</td><td>{}</td><td>{}</td><td>{}</td><td>{revoke}</td></tr>",
        esc(&item.name),
        esc(&item.username),
        esc(&t(l, &format!("role.{}", item.role.as_str()))),
        esc(api_token::PREFIX),
        esc(&item.hint),
        time(&item.created_at),
        item.expires_at
            .as_deref()
            .map_or_else(|| esc(&t(l, "tokens.never")), time),
        item.last_used_at
            .as_deref()
            .map_or_else(|| esc(&t(l, "tokens.unused")), time),
        revoke = revoke,
    )
}

fn table(cx: &Ctx, items: &[TokenItem]) -> Markup {
    let l = cx.locale;
    if items.is_empty() {
        return empty_state(
            l,
            "tokens.empty_title",
            "tokens.empty",
            "#create-token",
            "tokens.create",
        );
    }
    let rows: Markup = items.iter().map(|i| row(l, cx, i)).collect::<Markup>();
    let th = |k: &str| html!("<th scope=\"col\">{}</th>", esc(&t(l, k)));
    html!(
        "<table><thead><tr>{}{}{}{}{}{}{}<th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>",
        th("tokens.col.name"),
        th("tokens.col.owner"),
        th("tokens.col.role"),
        th("tokens.col.token"),
        th("tokens.col.created"),
        th("tokens.col.expires"),
        th("tokens.col.used"),
        rows = rows,
    )
}

/// The whole page. `notes` is trusted HTML built here (alerts, or the one-time secret).
async fn render(
    st: &AppState,
    cx: &Ctx,
    status: StatusCode,
    notes: &Markup,
    user: Uuid,
    role: Role,
) -> Response {
    let l = cx.locale;
    let only_user = (role != Role::Owner).then_some(user);
    let items = match api_token::list(&st.pool, only_user).await {
        Ok(i) => i,
        Err(e) => {
            return internal(l, format_args!("list api tokens failed: {e}"));
        }
    };
    let body = html!(
        "<p>{}</p>{notes}{}{}",
        esc(&t(l, "tokens.intro")),
        table(cx, &items),
        create_form(cx, role),
        notes = notes,
    );
    page(l, status, "tokens.title", &nav(cx), &body)
}

pub async fn get(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageTokens, "tokens").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let notes = if q.contains_key("revoked") {
        html!("<p>{}</p>", esc(&t(cx.locale, "tokens.revoked")))
    } else {
        Markup::default()
    };
    render(
        &st,
        &cx,
        StatusCode::OK,
        &notes,
        a.info.user_id,
        a.info.role,
    )
    .await
}

async fn refuse(st: &AppState, cx: &Ctx, key: &str, user: Uuid, role: Role) -> Response {
    let notes = alert(cx.locale, key);
    render(st, cx, StatusCode::UNPROCESSABLE_ENTITY, &notes, user, role).await
}

#[derive(Deserialize)]
pub struct CreateForm {
    name: String,
    role: String,
    #[serde(default)]
    expires: String,
}

pub async fn create_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Form(f): Form<CreateForm>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageTokens, "tokens").await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (user, creator) = (a.info.user_id, a.info.role);
    let l = cx.locale;
    let Some(name) = valid_name(&f.name) else {
        return refuse(&st, &cx, "tokens.err.name", user, creator).await;
    };
    let Some(role) = Role::parse(&f.role) else {
        return refuse(&st, &cx, "tokens.err.role", user, creator).await;
    };
    if !api_token::may_grant(creator, role) {
        audit(
            &st,
            who(a),
            actions::TOKEN_DENIED,
            "tokens",
            Outcome::Denied,
            serde_json::json!({ "reason": "role_above_creator", "requested": role.as_str() }),
        )
        .await;
        return refuse(&st, &cx, "tokens.err.role", user, creator).await;
    }
    let Some(days) = parse_expiry(&f.expires) else {
        return refuse(&st, &cx, "tokens.err.expiry", user, creator).await;
    };
    // A token that never expires is lasting access: an Owner confirms who they are first.
    if days.is_none()
        && creator == Role::Owner
        && let Some(r) =
            crate::web::servers::terminal::not_just_confirmed(&st, &cx, a, "/settings/tokens").await
    {
        return r;
    }
    let g = match api_token::generate() {
        Ok(v) => v,
        Err(e) => return internal(l, format_args!("generate failed: {e}")),
    };
    let session = Some(a.id_hash.as_slice());
    let created =
        api_token::create_for_session(&st.pool, user, name, role, &g, days, session).await;
    let id = match created {
        Ok(Some(id)) => id,
        Ok(None) => return refuse(&st, &cx, "tokens.err.limit", user, creator).await,
        Err(e) => {
            return internal(l, format_args!("create api token failed: {e}"));
        }
    };
    audit(
        &st,
        who(a),
        actions::TOKEN_CREATE,
        &format!("token:{id}"),
        Outcome::Success,
        serde_json::json!({ "name": name, "role": role.as_str(), "expires_in_days": days }),
    )
    .await;
    // The secret exists only in this response. It is not stored and cannot be shown again.
    let notes = html!(
        "<h2>{}</h2><p>{}</p><p><code class=\"mono\">{}</code></p>",
        esc(&t(l, "tokens.created_title")),
        esc(&t(l, "tokens.created_hint")),
        esc(&g.secret),
    );
    render(&st, &cx, StatusCode::OK, &notes, user, creator).await
}

pub async fn revoke_post(
    State(st): State<AppState>,
    Extension(cx): Extension<Ctx>,
    Path(id): Path<Uuid>,
) -> Response {
    let a = match authorize(&st, &cx, Action::ManageTokens, &format!("token:{id}")).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // An Admin can revoke only their own tokens; the Owner can revoke any.
    let only_user = (a.info.role != Role::Owner).then_some(a.info.user_id);
    let tokens = match api_token::list(&st.pool, only_user).await {
        Ok(v) => v,
        Err(e) => {
            return internal(cx.locale, format_args!("api tokens not read: {e}"));
        }
    };
    let Some(token) = tokens.into_iter().find(|i| i.id == id) else {
        return not_found(cx.locale);
    };
    if let Some(r) = confirm::ask(
        &cx,
        "tokens.revoke",
        &token.name,
        "confirm.token",
        "/settings/tokens",
        &[],
    ) {
        return r;
    }
    match api_token::revoke(&st.pool, id, only_user).await {
        Ok(true) => {
            audit(
                &st,
                who(a),
                actions::TOKEN_REVOKE,
                &format!("token:{id}"),
                Outcome::Success,
                serde_json::json!({}),
            )
            .await;
            redirect("/settings/tokens?revoked=1")
        }
        Ok(false) => not_found(cx.locale),
        Err(e) => internal(cx.locale, format_args!("revoke api token failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_creator_is_offered_only_roles_up_to_their_own() {
        assert_eq!(
            grantable(Role::Owner),
            vec![Role::Owner, Role::Admin, Role::Viewer]
        );
        assert_eq!(grantable(Role::Admin), vec![Role::Admin, Role::Viewer]);
        assert_eq!(grantable(Role::Viewer), vec![Role::Viewer]);
    }

    #[test]
    fn names_are_plain_and_short() {
        assert_eq!(valid_name("  ci deploy  "), Some("ci deploy"));
        assert_eq!(valid_name(""), None);
        assert_eq!(valid_name("   "), None);
        assert_eq!(valid_name("a\nb"), None);
        assert_eq!(valid_name(&"x".repeat(65)), None);
        assert!(valid_name(&"x".repeat(64)).is_some());
    }

    #[test]
    fn expiry_is_never_or_an_offered_duration() {
        assert_eq!(parse_expiry(""), Some(None));
        assert_eq!(parse_expiry("never"), Some(None));
        assert_eq!(parse_expiry("30"), Some(Some(30)));
        assert_eq!(parse_expiry("365"), Some(Some(365)));
        assert_eq!(parse_expiry("7"), None);
        assert_eq!(parse_expiry("-1"), None);
        assert_eq!(parse_expiry("x"), None);
    }
}
