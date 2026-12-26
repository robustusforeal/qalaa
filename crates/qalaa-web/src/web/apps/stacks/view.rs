//! HTML of the page: values in, markup out.

use super::*;
use crate::html;
use crate::web::markup::Markup;

pub(super) fn status_label(l: Locale, s: Status) -> Markup {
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
        &html!(
            "{}<p><a href=\"/stacks\">&larr;</a></p>",
            alert(cx.locale, key)
        ),
    )
}

/// The message of a refusal and what it is about, for the page.
pub(super) fn refusal_alert(l: Locale, r: &Refusal) -> Markup {
    if r.detail.is_empty() {
        return alert(l, r.key);
    }
    html!(
        "<p role=\"alert\" class=\"err\">{} <span class=\"mono\" dir=\"ltr\">{}</span></p>",
        esc(&t(l, r.key)),
        esc(&r.detail)
    )
}

/// The two extra fields of the add-domain form for a stack: which service, and its port.
pub(in crate::web) fn route_fields(l: Locale, row: &StackRow, service: &str, port: &str) -> Markup {
    let port = if port.is_empty() { "80" } else { port };
    let options: Markup = stack::check(&row.compose, &row.name)
        .map(|c| c.services)
        .unwrap_or_default()
        .iter()
        .map(|s| {
            let chosen = if s == service { " selected" } else { "" };
            html!(
                "<option value=\"{0}\"{chosen}>{0}</option>",
                esc(s),
                chosen = chosen
            )
        })
        .collect::<Markup>();
    html!(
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
        options = options,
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
    let options: Markup = servers
        .iter()
        .map(|s| {
            let sel = if s.id.to_string() == chosen {
                " selected"
            } else {
                ""
            };
            html!(
                "<option value=\"{}\"{sel}>{}</option>",
                s.id,
                esc(&s.name),
                sel = sel
            )
        })
        .collect::<Markup>();
    let shown = match problem {
        Some(Problem::Key(k)) => alert(l, k),
        Some(Problem::Refused(r)) => refusal_alert(l, r),
        None => Markup::default(),
    };
    let inner = html!(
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
        shown = shown,
        options = options,
    );
    page(
        l,
        status,
        "stacks.add",
        &nav(cx),
        &html!(
            "{}{}",
            form_l(l, "/stacks/new", &cx.csrf, &inner),
            rules_note(l)
        ),
    )
}

/// What a file may and may not hold, under every form that takes one.
pub(super) fn rules_note(l: Locale) -> Markup {
    html!("<p>{}</p>", esc(&t(l, "stacks.compose_hint")))
}

pub(super) fn action_form(cx: &Ctx, id: Uuid, verb: &str, key: &str, danger: bool) -> Markup {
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
) -> Markup {
    let l = cx.locale;
    let rows: Markup = names
        .iter()
        .map(|n| {
            let s = live.and_then(|v| v.iter().find(|s| &s.service == n));
            let (state, text) = s.map_or_else(
                || (html!("-"), Markup::default()),
                |s| (esc(&s.state), esc(&s.status)),
            );
            let logs = if can_logs {
                html!(
                    "<a href=\"/stacks/{}/logs/{}\">{}</a>",
                    row.id,
                    esc(n),
                    esc(&t(l, "stacks.logs.link"))
                )
            } else {
                Markup::default()
            };
            html!(
                "<tr><td class=\"mono\">{}</td><td>{state}</td><td>{text}</td><td>{logs}</td></tr>",
                esc(n),
                state = state,
                text = text,
                logs = logs
            )
        })
        .collect::<Markup>();
    html!(
        "<table><thead><tr><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\">{}</th><th scope=\"col\"></th></tr></thead><tbody>{rows}</tbody></table>",
        esc(&t(l, "stacks.col.service")),
        esc(&t(l, "stacks.col.state")),
        esc(&t(l, "apps.col.status")),
        rows = rows,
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
    let inner = html!(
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
    let body = html!(
        "<h2>{}</h2>{}{}<p><a href=\"/stacks/{}\">&larr;</a></p>",
        esc(&row.name),
        form_l(l, &format!("/stacks/{}/edit", row.id), &cx.csrf, &inner),
        rules_note(l),
        row.id
    );
    page(l, status, "stacks.edit", &nav(cx), &body)
}
