//! HTML of the page: values in, markup out.

use super::*;
use crate::html;
use crate::web::markup::Markup;

/// Shown on the confirmation page when the login or Docker does not work. Saving is still
/// allowed, but only with the box ticked.
pub(super) fn problem_box(l: Locale, problem: Option<&Status>) -> Markup {
    let Some(p) = problem else {
        return Markup::default();
    };
    html!(
        "<p role=\"alert\"><strong>{}</strong></p><p>{}</p><p><label><input type=\"checkbox\" name=\"save_anyway\" value=\"1\" required> {}</label></p>",
        status_cell(l, p),
        esc(&t(l, "servers.check.failed")),
        esc(&t(l, "servers.check.save_anyway")),
    )
}

pub(super) fn status_cell(l: Locale, s: &Status) -> Markup {
    match s {
        Status::Online(v) => html!("{} ({})", esc(&t(l, "servers.status.online")), esc(v)),
        Status::HostKeyRefused => esc(&t(l, "servers.status.hostkey")),
        Status::KeyNeedsPassphrase => esc(&t(l, "servers.status.key_passphrase_missing")),
        Status::KeyWrongPassphrase => esc(&t(l, "servers.status.key_passphrase_wrong")),
        Status::KeyRejected => esc(&t(l, "servers.status.key_rejected")),
        Status::DockerMissing => esc(&t(l, "servers.status.docker_missing")),
        Status::DockerDenied => esc(&t(l, "servers.status.docker_denied")),
        Status::DockerFailed => esc(&t(l, "servers.status.docker_failed")),
        Status::Unreachable => esc(&t(l, "servers.status.unreachable")),
    }
}

/// The pinned key as a short prefix, with the whole value in the tooltip. The edit page shows it whole.
pub(super) fn fingerprint_cell(fp: &str) -> Markup {
    let short = crate::web::apps::app_pages::short(fp);
    let dots = if short.len() < fp.len() {
        "\u{2026}"
    } else {
        ""
    };
    html!(
        "<td class=\"mono nw\" title=\"{}\">{}{dots}</td>",
        esc(fp),
        esc(short),
        dots = dots
    )
}

/// Every header cell has a label, the last column included.
pub(super) fn table_head(l: Locale) -> Markup {
    let cols = [
        "servers.col.name",
        "servers.col.host",
        "servers.col.port",
        "servers.col.status",
        "servers.col.fingerprint",
        "servers.col.actions",
    ];
    let th: Markup = cols
        .iter()
        .map(|k| html!("<th scope=\"col\">{}</th>", esc(&t(l, k))))
        .collect::<Markup>();
    html!("<thead><tr>{th}</tr></thead>", th = th)
}

pub(super) fn new_form(
    cx: &Ctx,
    status: StatusCode,
    error_key: Option<&str>,
    v: Option<&NewServer>,
    default_key: &str,
) -> Response {
    let l = cx.locale;
    let g = |f: fn(&NewServer) -> &str| v.map_or("", f);
    let inner = html!(
        "<p>{}</p><p><a href=\"/servers/key\">{}</a></p>{}{}{}{}{}{}{}",
        esc(&t(l, "servers.add_intro")),
        esc(&t(l, "servers.key_link")),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field_err(
            l,
            "servers.field.name",
            "name",
            "text",
            g(|n| &n.name),
            "required maxlength=\"100\"",
            err_if(
                error_key,
                &["servers.invalid.name", "servers.invalid.duplicate"]
            )
        ),
        field_err(
            l,
            "servers.field.host",
            "host",
            "text",
            g(|n| &n.host),
            "required maxlength=\"255\" dir=\"ltr\"",
            err_if(error_key, &["servers.invalid.host"])
        ),
        field_err(
            l,
            "servers.field.port",
            "port",
            "number",
            if v.is_some() { g(|n| &n.port) } else { "22" },
            "required min=\"1\" max=\"65535\"",
            err_if(error_key, &["servers.invalid.port"])
        ),
        field_err(
            l,
            "servers.field.user",
            "user",
            "text",
            g(|n| &n.user),
            "required maxlength=\"64\" dir=\"ltr\"",
            err_if(error_key, &["servers.invalid.user"])
        ),
        field_err(
            l,
            "servers.field.key_path",
            "key_path",
            "text",
            if v.is_some() {
                g(|n| &n.key_path)
            } else {
                default_key
            },
            "required maxlength=\"512\" dir=\"ltr\"",
            err_if(error_key, &["servers.invalid.key"])
        ),
        submit(l, "servers.connect"),
    );
    page(
        l,
        status,
        "servers.add",
        &nav(cx),
        &form_l(l, "/servers/new", &cx.csrf, &inner),
    )
}

pub(super) fn confirm_page(
    cx: &Ctx,
    rec: &ServerRecord,
    fp: &str,
    problem: Option<&Status>,
) -> Response {
    let l = cx.locale;
    let inner = html!(
        "<p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p>{}{}{}{}{}{}{}{}",
        esc(&t(l, "servers.confirm_intro")),
        esc(fp),
        esc(&t(l, "servers.confirm_warning")),
        hidden("name", &rec.name),
        hidden("host", &rec.host),
        hidden("port", &rec.port.to_string()),
        hidden("user", &rec.ssh_user),
        hidden("key_path", &rec.ssh_key_path),
        hidden("fingerprint", fp),
        problem_box(l, problem),
        submit(l, "servers.confirm"),
    );
    page(
        l,
        StatusCode::OK,
        "servers.confirm_title",
        &nav(cx),
        &form("/servers/confirm", &cx.csrf, &inner),
    )
}

pub(super) fn edit_form(
    cx: &Ctx,
    status: StatusCode,
    error_key: Option<&str>,
    old: &ServerRecord,
    v: Option<&EditServer>,
) -> Response {
    let l = cx.locale;
    let host = v.map_or(old.host.as_str(), |f| f.host.as_str());
    let port = v.map_or_else(|| old.port.to_string(), |f| f.port.clone());
    let user = v.map_or(old.ssh_user.as_str(), |f| f.user.as_str());
    let inner = html!(
        "<p>{}</p><p>{} <code class=\"mono\" dir=\"ltr\">{}</code></p>{}{}{}{}{}",
        esc(&t(l, "servers.edit.intro")),
        esc(&t(l, "servers.edit.current_key")),
        esc(&old.host_key_fingerprint),
        error_key.map(|k| alert(l, k)).unwrap_or_default(),
        field_err(
            l,
            "servers.field.host",
            "host",
            "text",
            host,
            "required maxlength=\"255\" dir=\"ltr\"",
            err_if(error_key, &["servers.invalid.host"])
        ),
        field_err(
            l,
            "servers.field.port",
            "port",
            "number",
            &port,
            "required min=\"1\" max=\"65535\"",
            err_if(error_key, &["servers.invalid.port"])
        ),
        field_err(
            l,
            "servers.field.user",
            "user",
            "text",
            user,
            "required maxlength=\"64\" dir=\"ltr\"",
            err_if(error_key, &["servers.invalid.user"])
        ),
        submit(l, "servers.connect"),
    );
    let body = html!(
        "<h2>{}: {}</h2>{}",
        esc(&t(l, "servers.edit.title")),
        esc(&old.name),
        form_l(l, &format!("/servers/{}/edit", old.id), &cx.csrf, &inner),
    );
    page(l, status, "servers.edit.title", &nav(cx), &body)
}

pub(super) fn edit_confirm_page(
    cx: &Ctx,
    old: &ServerRecord,
    rec: &ServerRecord,
    fp: &str,
    problem: Option<&Status>,
) -> Response {
    let id = old.id;
    let l = cx.locale;
    let verdict = if fp == old.host_key_fingerprint {
        "servers.edit.same_key"
    } else {
        "servers.edit.changed_key"
    };
    let inner = html!(
        "<p>{}</p><p>{}</p><p><code dir=\"ltr\">{}</code></p><p>{}</p><p><code dir=\"ltr\">{}</code></p><p><strong>{}</strong></p><p>{}</p>{}{}{}{}{}{}",
        esc(&t(l, "servers.confirm_intro")),
        esc(&t(l, "servers.edit.current_key")),
        esc(&old.host_key_fingerprint),
        esc(&t(l, "servers.edit.new_key")),
        esc(fp),
        esc(&t(l, verdict)),
        esc(&t(l, "servers.confirm_warning")),
        hidden("host", &rec.host),
        hidden("port", &rec.port.to_string()),
        hidden("user", &rec.ssh_user),
        hidden("fingerprint", fp),
        problem_box(l, problem),
        submit(l, "servers.confirm"),
    );
    page(
        l,
        StatusCode::OK,
        "servers.confirm_title",
        &nav(cx),
        &form(&format!("/servers/{id}/edit/confirm"), &cx.csrf, &inner),
    )
}

/// One shell line that authorizes `public_line` for the login user. The line holds only
/// base64, `-` and the fixed comment, so single quotes are safe.
pub fn authorize_command(public_line: &str) -> String {
    format!(
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '{public_line}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
    )
}
