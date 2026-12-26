//! HTML of the page: values in, markup out.

use super::*;
use crate::html;
use crate::web::markup::Markup;

/// `of` names the user of a row select; the invite select is named by its visible label.
pub(super) fn role_select(
    l: Locale,
    name: &'static str,
    current: Option<Role>,
    of: Option<&str>,
) -> Markup {
    let opt = |r: Role| {
        let sel = if current == Some(r) { " selected" } else { "" };
        html!(
            "<option value=\"{}\"{sel}>{}</option>",
            r.as_str(),
            esc(&t(l, &format!("role.{}", r.as_str()))),
            sel = sel
        )
    };
    let label = of.map_or_else(Markup::default, |user| {
        html!(
            " aria-label=\"{} {}\"",
            esc(&t(l, "users.col.role")),
            esc(user)
        )
    });
    html!(
        "<select name=\"{name}\"{label}>{}{}</select>",
        opt(Role::Admin),
        opt(Role::Viewer),
        name = name,
        label = label
    )
}

/// The invite links that still work, each with a button that cancels it.
pub(super) fn pending_invites(cx: &Ctx, invites: &[store::PendingInvite]) -> Markup {
    let l = cx.locale;
    if invites.is_empty() {
        return Markup::default();
    }
    let rows: Markup = invites
        .iter()
        .map(|i| {
            html!(
                "<tr><td>{}</td><td>{}</td><td dir=\"ltr\">{}</td><td>{}</td></tr>",
                esc(&t(l, &format!("role.{}", i.role.as_str()))),
                esc(&i.created_by),
                esc(&crate::web::monitoring::monitoring_pages::utc_text(
                    i.expires_at
                )),
                form(
                    &format!("/users/invites/{}/revoke", i.id),
                    &cx.csrf,
                    &submit(l, "users.invite_revoke"),
                ),
            )
        })
        .collect::<Markup>();
    html!(
        "<h3>{}</h3><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th></th></tr></thead>\
         <tbody>{rows}</tbody></table>",
        esc(&t(l, "users.invite_pending")),
        esc(&t(l, "users.col.role")),
        esc(&t(l, "users.invite_by")),
        esc(&t(l, "users.invite_expires")),
        rows = rows,
    )
}

/// The address that links the account to the company sign-in, with a form to change it.
/// The Owner stays a local account, so it has none.
pub(super) fn email_cell(cx: &Ctx, u: &store::UserListItem) -> Markup {
    if u.role == Role::Owner {
        return html!("-");
    }
    let l = cx.locale;
    form(
        &format!("/users/{}/email", u.id),
        &cx.csrf,
        &html!(
            "<input type=\"email\" name=\"email\" value=\"{}\" maxlength=\"254\" dir=\"ltr\" \
             aria-label=\"{} {}\" autocomplete=\"off\">{}",
            esc(u.email.as_deref().unwrap_or("")),
            esc(&t(l, "users.col.email")),
            esc(&u.username),
            named(
                html!(
                    "<button type=\"submit\">{}</button>",
                    esc(&t(l, "users.email_save"))
                ),
                &u.username
            )
        ),
    )
}

/// "All apps", or "Limited (n)" with a link to the page that changes it. The Owner has no
/// limit and no link.
pub(super) fn apps_cell(l: Locale, u: &store::UserListItem) -> Markup {
    if u.role == Role::Owner {
        return esc(&t(l, "users.apps_all"));
    }
    let state = match u.scope.ids() {
        None => t(l, "users.apps_all"),
        Some(ids) => format!("{} ({})", t(l, "users.apps_limited"), ids.len()),
    };
    html!(
        "{} <a href=\"/users/{}/apps\">{}</a>",
        esc(&state),
        u.id,
        esc(&t(l, "users.apps_edit"))
    )
}

pub(super) fn invite_error(cx: &Ctx, status: StatusCode, key: &str) -> Response {
    let l = cx.locale;
    page(l, status, "users.title", &nav(cx), &alert(l, key))
}

/// UTC text of the moment an invite made now stops working.
pub(super) fn expiry_text(ttl: std::time::Duration) -> String {
    let ttl = i64::try_from(ttl.as_secs()).unwrap_or(0);
    crate::web::monitoring::monitoring_pages::utc_text(now_secs().saturating_add(ttl))
}

pub(super) fn accept_page(
    cx: &Ctx,
    token: &str,
    status: StatusCode,
    error_key: Option<&str>,
) -> Response {
    let l = cx.locale;
    let inner = html!(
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

pub(super) fn invalid_invite(l: Locale) -> Response {
    page(
        l,
        StatusCode::NOT_FOUND,
        "invite.title",
        &Markup::default(),
        &alert(l, "invite.invalid"),
    )
}
