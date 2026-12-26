//! HTML of the page: values in, markup out.

use super::*;

pub(super) fn status_label(l: Locale, s: Status) -> String {
    let key = match s {
        Status::Created => "stacks.status.created",
        Status::Deploying => "stacks.status.deploying",
        Status::Running => "stacks.status.running",
        Status::Stopped => "stacks.status.stopped",
        Status::Failed => "stacks.status.failed",
    };
    esc(&t(l, key))
}

pub(super) fn error_page(cx: &Ctx, status: StatusCode, key: &str) -> Response {
    page(
        cx.locale,
        status,
        "stacks.title",
        &nav(cx),
        &format!(
            "{}<p><a href=\"/stacks\">&larr;</a></p>",
            alert(cx.locale, key)
        ),
    )
}

/// The message of a refusal and what it is about, for the page.
pub(super) fn refusal_alert(l: Locale, r: &Refusal) -> String {
    if r.detail.is_empty() {
        return alert(l, r.key);
    }
    format!(
        "<p role=\"alert\" class=\"err\">{} <span class=\"mono\" dir=\"ltr\">{}</span></p>",
        esc(&t(l, r.key)),
        esc(&r.detail)
    )
}

/// The two extra fields of the add-domain form for a stack: which service, and its port.
pub(in crate::web) fn route_fields(l: Locale, row: &StackRow, service: &str, port: &str) -> String {
    let port = if port.is_empty() { "80" } else { port };
    let options: String = stack::check(&row.compose, &row.name)
        .map(|c| c.services)
        .unwrap_or_default()
        .iter()
        .map(|s| {
            let chosen = if s == service { " selected" } else { "" };
            format!("<option value=\"{0}\"{chosen}>{0}</option>", esc(s))
        })
        .collect();
    format!(
        "<p><label>{}<br><select name=\"service\" required>{options}</select></label></p>{}",
        esc(&t(l, "stacks.field.service")),
        field(
            l,
            "stacks.field.port",
            "port",
            "number",
            port,
            "required min=\"1\" max=\"65535\""
        ),
    )
}

pub(super) fn new_form(
    cx: &Ctx,
    status: StatusCode,
    servers: &[ServerRecord],
    problem: Option<&Problem>,
    v: Option<&NewForm>,
) -> Response {
    let l = cx.locale;
    let chosen = v.map_or("", |f| f.server.as_str());
    let options: String = servers
        .iter()
        .map(|s| {
            let sel = if s.id.to_string() == chosen {
                " selected"
            } else {
                ""
            };
            format!("<option value=\"{}\"{sel}>{}</option>", s.id, esc(&s.name))
        })
        .collect();
    let shown = match problem {
        Some(Problem::Key(k)) => alert(l, k),
        Some(Problem::Refused(r)) => refusal_alert(l, r),
        None => String::new(),
    };
    let inner = format!(
        "<p>{}</p>{shown}<p><label>{}<br><select name=\"server\" required>{options}</select></label></p>{}{}{}",
        esc(&t(l, "stacks.add_intro")),
        esc(&t(l, "apps.field.server")),
        field(
            l,
            "apps.field.name",
            "name",
            "text",
            v.map_or("", |f| f.name.as_str()),
            "required maxlength=\"40\" dir=\"ltr\""
        ),
        textarea(
            l,
            "stacks.field.compose",
            "compose",
            v.map_or("", |f| f.compose.as_str()),
            "required rows=\"18\" dir=\"ltr\" spellcheck=\"false\" autocomplete=\"off\""
        ),
        submit(l, "stacks.create"),
    );
    page(
        l,
        status,
        "stacks.add",
        &nav(cx),
        &format!(
            "{}{}",
            form_l(l, "/stacks/new", &cx.csrf, &inner),
            rules_note(l)
        ),
    )
}

/// What a file may and may not hold, under every form that takes one.
pub(super) fn rules_note(l: Locale) -> String {
    format!("<p>{}</p>", esc(&t(l, "stacks.compose_hint")))
}

pub(super) fn action_form(cx: &Ctx, id: Uuid, verb: &str, key: &str, danger: bool) -> String {
    let l = cx.locale;
    let button = if danger {
        submit_danger(l, key)
    } else {
        submit_quiet(l, key)
    };
    form(&format!("/stacks/{id}/{verb}"), &cx.csrf, &button)
}

pub(super) fn services_table(
    cx: &Ctx,
    row: &StackRow,
    names: &[String],
    live: Option<&[ServiceState]>,
    can_logs: bool,
) -> String {
    let l = cx.locale;
    let rows: String = names
        .iter()
        .map(|n| {
            let s = live.and_then(|v| v.iter().find(|s| &s.service == n));
            let (state, text) = s.map_or_else(
                || ("-".to_owned(), String::new()),
                |s| (esc(&s.state), esc(&s.status)),
            );
            let logs = if can_logs {
                format!(
                    "<a href=\"/stacks/{}/logs/{}\">{}</a>",
                    row.id,
                    esc(n),
                    esc(&t(l, "stacks.logs.link"))
                )
            } else {
                String::new()
            };
            format!(
                "<tr><td class=\"mono\">{}</td><td>{state}</td><td>{text}</td><td>{logs}</td></tr>",
                esc(n)
            )
        })
        .collect();
    format!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "stacks.col.service")),
        esc(&t(l, "stacks.col.state")),
        esc(&t(l, "apps.col.status")),
    )
}

pub(super) fn edit_page(
    cx: &Ctx,
    row: &StackRow,
    status: StatusCode,
    text: &str,
    refusal: Option<&Refusal>,
) -> Response {
    let l = cx.locale;
    let inner = format!(
        "{}{}{}",
        refusal.map(|r| refusal_alert(l, r)).unwrap_or_default(),
        textarea(
            l,
            "stacks.field.compose",
            "compose",
            text,
            "required rows=\"18\" dir=\"ltr\" spellcheck=\"false\" autocomplete=\"off\""
        ),
        submit(l, "stacks.save"),
    );
    let body = format!(
        "<h2>{}</h2>{}{}<p><a href=\"/stacks/{}\">&larr;</a></p>",
        esc(&row.name),
        form_l(l, &format!("/stacks/{}/edit", row.id), &cx.csrf, &inner),
        rules_note(l),
        row.id
    );
    page(l, status, "stacks.edit", &nav(cx), &body)
}
