//! Tiny server-side HTML helpers. Every dynamic value goes through `esc`.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::appearance::{Appearance, Density, Theme};
use qalaa_core::digest::csp_hash;
use qalaa_core::i18n::{Locale, t};

use crate::web::sidebar::SIDE_MARK;

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

/// What the sidebar, terminal and log pages add: one script of ours and its connections.
const OWN_SCRIPT: &str = "script-src 'self'; connect-src 'self'; ";

/// The policy of a page. Its one `<style>` block is allowed by hash, so no style that did not
/// come from the panel applies, and neither does a `style=` attribute.
pub fn page_csp(html: &str, script: &str, form_action: &str) -> HeaderValue {
    let style = html
        .split_once("<style>")
        .and_then(|(_, rest)| rest.split_once("</style>"))
        .map_or_else(|| "'none'".to_owned(), |(css, _)| csp_hash(css));
    HeaderValue::from_str(&format!(
        "default-src 'none'; style-src {style}; {script}img-src 'self'; \
         form-action {form_action}; frame-ancestors 'none'; base-uri 'none'"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'"))
}

/// The search form in the top bar. A plain GET form, so it works without script.
fn search_box(locale: Locale) -> String {
    let label = esc(&t(locale, "search.label"));
    format!(
        "<form method=\"get\" action=\"/search\" role=\"search\" class=\"srch\">\
         <input type=\"search\" id=\"q-box\" name=\"q\" maxlength=\"64\" autocomplete=\"off\" \
         aria-label=\"{label}\" data-empty=\"{empty}\" data-count=\"{count}\" data-count-one=\"{one}\" placeholder=\"{ph}\"></form>\
         <script src=\"/search.js\"></script>",
        ph = esc(&t(locale, "search.placeholder")),
        empty = esc(&t(locale, "search.empty")),
        count = esc(&t(locale, "search.count")),
        one = esc(&t(locale, "search.count_one")),
    )
}

/// Puts every table of `html` in a box that scrolls sideways and can be reached with the
/// keyboard, so a wide table on a narrow screen stays a real table for a screen reader.
/// The tables themselves are left as they are. Values inside `html` are already escaped, so
/// a literal `<table` is always ours.
pub fn scroll_tables(locale: Locale, html: &str) -> String {
    if !html.contains("<table") {
        return html.to_owned();
    }
    let open = format!(
        "<div class=\"scroll\" role=\"region\" tabindex=\"0\" aria-label=\"{}\"><table",
        esc(&t(locale, "table.scroll"))
    );
    html.replace("<table", &open)
        .replace("</table>", "</table></div>")
}

/// Adds the required-field note at the top of every form that has a required field and does
/// not carry it yet, so no page can forget it. The note goes right after the opening tag.
pub fn required_notes(locale: Locale, html: &str) -> String {
    const CLOSE: &str = "</form>";
    if !html.contains("class=\"req\"") {
        return html.to_owned();
    }
    let note = required_note(locale);
    let mut out = String::with_capacity(html.len() + note.len());
    let mut rest = html;
    while let Some(start) = rest.find("<form") {
        let after = &rest[start..];
        let (Some(tag_end), Some(close)) = (after.find('>'), after.find(CLOSE)) else {
            break;
        };
        let (form, tail) = after.split_at(close + CLOSE.len());
        out.push_str(&rest[..start]);
        if form.contains("class=\"req\"") && !form.contains(&note) {
            out.push_str(&form[..=tag_end]);
            out.push_str(&note);
            out.push_str(&form[tag_end + 1..]);
        } else {
            out.push_str(form);
        }
        rest = tail;
    }
    out.push_str(rest);
    out
}

/// The page text for one appearance. The theme and density become fixed words on `<html>`,
/// the accent a validated color inside the stylesheet, the name escaped text.
pub fn page_html(
    ap: &Appearance,
    locale: Locale,
    title_key: &str,
    nav: &str,
    body: &str,
) -> String {
    let theme = match ap.theme {
        Theme::Auto => String::new(),
        th => format!(" data-theme=\"{}\"", th.as_str()),
    };
    let density = match ap.density {
        Density::Comfortable => String::new(),
        d => format!(" data-density=\"{}\"", d.as_str()),
    };
    let app = if ap.name().is_empty() {
        esc(&t(locale, "app.name"))
    } else {
        esc(ap.name())
    };
    // A sidebar sits beside the page; the small bar before sign-in stays in the header.
    let (side, bar, open, close) = if nav.starts_with(SIDE_MARK) {
        (
            format!("<script src=\"/sidebar.js\"></script>{nav}"),
            search_box(locale),
            "<div class=\"shell\">",
            "</div>",
        )
    } else {
        (String::new(), nav.to_owned(), "", "")
    };
    format!(
        "<!DOCTYPE html><html lang=\"{lang}\" dir=\"{dir}\"{theme}{density}><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">\
         <title>{title} - {app}</title><style>{css}</style></head><body>\
         <a class=\"skip\" href=\"#main\">{skip}</a>{open}{side}<main id=\"main\" tabindex=\"-1\">\
         <header><div class=\"brand\">{app}</div>{bar}</header><h1>{title}</h1>{body}\
         <footer>{footer}</footer></main>{close}</body></html>",
        lang = locale.code(),
        dir = locale.dir(),
        title = esc(&t(locale, title_key)),
        body = scroll_tables(locale, &required_notes(locale, body)),
        css = crate::style::stylesheet(ap),
        skip = esc(&t(locale, "a11y.skip")),
        footer = esc(&t(locale, "footer.status")),
    )
}

tokio::task_local! {
    /// The page a post came from: every refusal page rendered for it links back there.
    pub static BACK: String;
    /// The saved appearance, read once per request.
    pub static LOOK: Appearance;
}

/// A full page. `nav` is pre-built HTML (already escaped) or empty.
pub fn page(
    locale: Locale,
    status: StatusCode,
    title_key: &str,
    nav: &str,
    body: &str,
) -> Response {
    let back = BACK
        .try_with(Clone::clone)
        .ok()
        .filter(|_| title_key == "error.title")
        .map(|to| {
            format!(
                "<p><a href=\"{}\">{}</a></p>",
                esc(&to),
                esc(&t(locale, "error.back"))
            )
        })
        .unwrap_or_default();
    let body = format!("{body}{back}");
    let html = page_html(
        &LOOK.try_with(Clone::clone).unwrap_or_default(),
        locale,
        title_key,
        nav,
        &body,
    );
    let script = if nav.starts_with(SIDE_MARK) {
        OWN_SCRIPT
    } else {
        ""
    };
    let csp = page_csp(&html, script, "'self'");
    let mut r = (status, html).into_response();
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, csp);
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r
}

pub fn redirect(to: &str) -> Response {
    let mut r = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r
}

/// What an app page action may report. The query names one of these, never its own text.
const DONE: &[&str] = &[
    "aborted",
    "app_created",
    "approval_policy_saved",
    "approval_refused",
    "approval_requested",
    "autorollback_saved",
    "deploy_queued",
    "domain_added",
    "domain_removed",
    "domain_saved",
    "domain_verified",
    "health_saved",
    "job_added",
    "job_deleted",
    "job_queued",
    "job_saved",
    "limits_saved",
    "maintenance_saved",
    "promoted",
    "rollback_queued",
    "routes_applied",
    "scan_policy_saved",
    "secrets_saved",
    "share_saved",
    "volume_added",
    "volume_removed",
];

/// Back to the app page with a status line saying what happened.
pub fn app_done(id: uuid::Uuid, what: &str) -> Response {
    debug_assert!(DONE.contains(&what), "unknown done key {what}");
    redirect(&format!("/apps/{id}?done={what}"))
}

/// The status line for a `done` query value; nothing for a value not in the list.
pub fn done_note(locale: Locale, query: &[(String, String)]) -> String {
    query
        .iter()
        .find(|(k, v)| k == "done" && DONE.contains(&v.as_str()))
        .map(|(_, v)| {
            let text = t(locale, &format!("done.{v}"));
            format!("<p role=\"status\">{}</p>", esc(&text))
        })
        .unwrap_or_default()
}

pub fn alert(locale: Locale, key: &str) -> String {
    format!(
        "<p role=\"alert\" class=\"err\">{}</p>",
        esc(&t(locale, key))
    )
}

pub fn hidden(name: &str, value: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
        esc(name),
        esc(value)
    )
}

/// The line under a list that is cut at `limit` rows; empty when the list holds all there is.
pub fn latest_note(locale: Locale, shown: usize, limit: i64) -> String {
    if i64::try_from(shown).unwrap_or(i64::MAX) < limit {
        return String::new();
    }
    let text = t(locale, "list.latest").replace("{n}", &limit.to_string());
    format!("<p class=\"muted\">{}</p>", esc(&text))
}

/// A panel timestamp: UTC, labelled, and kept left to right so an Arabic page does not swap
/// the date and the time. Takes `YYYY-MM-DD HH:MM...` with a space or a `T`; anything else,
/// such as the `-` of an empty cell, is only escaped.
pub fn time(stamp: &str) -> String {
    match stamp.get(..16) {
        Some(s) if s.as_bytes()[4] == b'-' && s.as_bytes()[13] == b':' => {
            format!("<time dir=\"ltr\">{} UTC</time>", esc(&s.replace('T', " ")))
        }
        _ => esc(stamp),
    }
}

/// The label text. A field that carries `required` also gets a star for the eyes (hidden from
/// assistive tools) and the word for them (visually hidden), so the state is not only an attribute.
fn label_text(locale: Locale, label_key: &str, extra: &str) -> String {
    let mut s = esc(&t(locale, label_key));
    if extra.split_whitespace().any(|w| w == "required") {
        s.push_str(&format!(
            "<span class=\"req\" aria-hidden=\"true\"> *</span><span class=\"sr\"> {}</span>",
            esc(&t(locale, "form.required"))
        ));
    }
    s
}

/// The one line above a form that has required fields.
pub fn required_note(locale: Locale) -> String {
    format!(
        "<p class=\"muted\">{}</p>",
        esc(&t(locale, "form.required_note"))
    )
}

/// The summary error key, when it is one of `keys`: the field that owns that error passes
/// the result to `field_err`.
pub fn err_if<'a>(key: Option<&'a str>, keys: &[&str]) -> Option<&'a str> {
    key.filter(|k| keys.contains(k))
}

/// One labelled input. `kind` is a fixed literal chosen by the caller.
pub fn field(
    locale: Locale,
    label_key: &str,
    name: &str,
    kind: &str,
    value: &str,
    extra: &str,
) -> String {
    field_err(locale, label_key, name, kind, value, extra, None)
}

/// Like `field`, and when `err_key` is given the input is marked invalid and points at a
/// message beside it, whose id is `{name}-err`.
pub fn field_err(
    locale: Locale,
    label_key: &str,
    name: &str,
    kind: &str,
    value: &str,
    extra: &str,
    err_key: Option<&str>,
) -> String {
    let attrs = err_key.map(|_| err_attrs(name)).unwrap_or_default();
    let msg = err_key
        .map(|k| err_msg(locale, name, k))
        .unwrap_or_default();
    format!(
        "<p><label>{label}<br><input type=\"{kind}\" name=\"{name}\" value=\"{value}\" {extra}{attrs}></label>{msg}</p>",
        label = label_text(locale, label_key, extra),
        value = esc(value),
        name = esc(name),
    )
}

/// The attributes that mark a control invalid and point at its message `{name}-err`.
pub fn err_attrs(name: &str) -> String {
    format!(
        " aria-invalid=\"true\" aria-describedby=\"{}-err\"",
        esc(name)
    )
}

/// The message beside a control in error, with the id `err_attrs` points at.
pub fn err_msg(locale: Locale, name: &str, key: &str) -> String {
    format!(
        "<span id=\"{}-err\" class=\"err ferr\">{}</span>",
        esc(name),
        esc(&t(locale, key))
    )
}

pub fn textarea(locale: Locale, label_key: &str, name: &str, value: &str, extra: &str) -> String {
    textarea_err(locale, label_key, name, value, extra, None)
}

/// Like `textarea`, with the same error marking as `field_err`.
pub fn textarea_err(
    locale: Locale,
    label_key: &str,
    name: &str,
    value: &str,
    extra: &str,
    err_key: Option<&str>,
) -> String {
    let attrs = err_key.map(|_| err_attrs(name)).unwrap_or_default();
    let msg = err_key
        .map(|k| err_msg(locale, name, k))
        .unwrap_or_default();
    format!(
        "<p><label>{label}<br><textarea name=\"{name}\" rows=\"6\" cols=\"60\" {extra}{attrs}>{value}</textarea></label>{msg}</p>",
        label = label_text(locale, label_key, extra),
        value = esc(value),
        name = esc(name),
    )
}

/// An empty list page: a short heading, one sentence and the link that fills the page.
/// `href` is a fixed path chosen by the caller.
pub fn empty_state(
    locale: Locale,
    title_key: &str,
    text_key: &str,
    href: &str,
    action_key: &str,
) -> String {
    empty_block("h2", locale, title_key, text_key, href, action_key)
}

/// `tag` is the heading element, a fixed literal.
fn empty_block(
    tag: &str,
    locale: Locale,
    title_key: &str,
    text_key: &str,
    href: &str,
    action_key: &str,
) -> String {
    format!(
        "<section class=\"empty\"><{tag}>{}</{tag}><p>{}</p><p><a href=\"{}\">{}</a></p></section>",
        esc(&t(locale, title_key)),
        esc(&t(locale, text_key)),
        esc(href),
        esc(&t(locale, action_key)),
    )
}

/// The empty state of a block that sits under a heading of its own (so its title is an `h3`).
/// Someone who may not add the first row only reads the sentence, with no link.
pub fn empty_section(
    locale: Locale,
    can_add: bool,
    title_key: &str,
    text_key: &str,
    href: &str,
    action_key: &str,
) -> String {
    if !can_add {
        return format!("<p>{}</p>", esc(&t(locale, text_key)));
    }
    empty_block("h3", locale, title_key, text_key, href, action_key)
}

/// Gives a block an `id`, so an empty state can link to the form below it. `id` is a fixed
/// literal chosen by the caller.
pub fn anchored(id: &str, inner: &str) -> String {
    format!("<div id=\"{}\">{inner}</div>", esc(id))
}

pub fn submit(locale: Locale, key: &str) -> String {
    format!(
        "<p><button type=\"submit\">{}</button></p>",
        esc(&t(locale, key))
    )
}

/// A button that is not the main action of its page: a row action, or a dismiss.
pub fn submit_quiet(locale: Locale, key: &str) -> String {
    format!(
        "<p><button type=\"submit\" class=\"quiet\">{}</button></p>",
        esc(&t(locale, key))
    )
}

/// The button of a form that removes or ends something.
pub fn submit_danger(locale: Locale, key: &str) -> String {
    format!(
        "<p><button type=\"submit\" class=\"danger\">{}</button></p>",
        esc(&t(locale, key))
    )
}

/// Names a row button after its row, such as "Delete API_KEY", so that a list of buttons can
/// be told apart. The name starts with the visible text.
pub fn named(button: String, row: &str) -> String {
    let Some((head, rest)) = button.split_once("\">") else {
        return button;
    };
    let label = rest.split('<').next().unwrap_or_default();
    format!("{head}\" aria-label=\"{label} {}\">{rest}", esc(row))
}

pub fn form(action: &str, csrf: &str, inner: &str) -> String {
    format!(
        "<form method=\"post\" action=\"{}\" autocomplete=\"off\">{}{}</form>",
        esc(action),
        hidden("csrf", csrf),
        inner
    )
}

/// Like `form`, and a form that holds a field with the required marker gets the one line
/// that explains the star above its fields.
pub fn form_l(locale: Locale, action: &str, csrf: &str, inner: &str) -> String {
    if inner.contains("class=\"req\"") {
        form(action, csrf, &format!("{}{inner}", required_note(locale)))
    } else {
        form(action, csrf, inner)
    }
}

/// A group of fields under a legend. `inner` is built by the caller from escaped parts.
pub fn fieldset(locale: Locale, legend_key: &str, inner: &str) -> String {
    format!(
        "<fieldset><legend>{}</legend>{inner}</fieldset>",
        esc(&t(locale, legend_key))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_markup_and_quotes() {
        assert_eq!(
            esc("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }

    #[test]
    fn the_shell_renders_the_chosen_appearance() {
        let ap = Appearance::new("#C2410C", "dark", "compact", "My <b>panel</b>").unwrap();
        let h = page_html(&ap, Locale::En, "error.title", "", "");
        assert!(h.contains("--accent:#c2410c;"));
        assert!(h.contains("data-theme=\"dark\""));
        assert!(h.contains("data-density=\"compact\""));
        assert!(h.contains("<div class=\"brand\">My &lt;b&gt;panel&lt;/b&gt;</div>"));
        assert!(!h.contains("<b>panel"));
        let d = page_html(&Appearance::default(), Locale::Ar, "error.title", "", "");
        assert!(!d.contains(" data-theme=\"") && !d.contains(" data-density=\""));
        assert!(d.contains("dir=\"rtl\"") && d.contains("--accent:#2f6fdb;"));
    }

    #[test]
    fn a_sidebar_moves_beside_the_page_and_the_small_bar_stays_in_the_header() {
        let ap = Appearance::default();
        let side = format!("{SIDE_MARK} aria-label=\"m\"></nav>");
        let h = page_html(&ap, Locale::En, "error.title", &side, "");
        assert!(h.contains(
            "<div class=\"shell\"><script src=\"/sidebar.js\"></script><nav class=\"side\""
        ));
        assert!(h.contains("</main></div>") && !h.contains("</div></div><nav"));
        let bar = page_html(&ap, Locale::En, "error.title", "<nav>x</nav>", "");
        assert!(bar.contains("</div><nav>x</nav></header>") && !bar.contains("sidebar.js"));
    }

    #[test]
    fn the_page_title_is_the_only_h1_and_a_skip_link_leads_to_main() {
        let ap = Appearance::default();
        for locale in [Locale::En, Locale::Ar] {
            let h = page_html(&ap, locale, "error.title", "", "<h2>part</h2>");
            assert_eq!(h.matches("<h1").count(), 1, "one h1");
            let title = esc(&t(locale, "error.title"));
            assert!(h.contains(&format!("<h1>{title}</h1>")));
            assert!(h.contains("<main id=\"main\" tabindex=\"-1\">"));
            let skip = format!(
                "<a class=\"skip\" href=\"#main\">{}</a>",
                t(locale, "a11y.skip")
            );
            assert!(h.contains(&skip), "the skip link is missing");
            let first_link = h.find("<a ").unwrap_or(usize::MAX);
            assert_eq!(h.find(&skip), Some(first_link), "the skip link comes first");
        }
    }

    #[test]
    fn a_required_field_shows_the_marker_and_an_optional_one_does_not() {
        let req = field(
            Locale::En,
            "login.username",
            "username",
            "text",
            "",
            "required",
        );
        assert!(req.contains("<span class=\"req\" aria-hidden=\"true\"> *</span>"));
        assert!(req.contains("<span class=\"sr\"> required</span>"));
        let opt = field(
            Locale::En,
            "login.username",
            "username",
            "text",
            "",
            "maxlength=\"9\"",
        );
        assert!(!opt.contains("req") && !opt.contains("class=\"sr\""));
        let aria = field(
            Locale::En,
            "login.username",
            "username",
            "text",
            "",
            "aria-required=\"true\"",
        );
        assert!(!aria.contains("class=\"req\""));
        let area = textarea(Locale::Ar, "login.username", "n", "", "required");
        assert!(area.contains("class=\"req\"") && area.contains("class=\"sr\""));
        assert!(required_note(Locale::En).contains("* required"));
    }

    #[test]
    fn a_field_in_error_points_at_its_message() {
        let h = field_err(
            Locale::En,
            "login.password",
            "p<w",
            "password",
            "",
            "required",
            Some("login.error"),
        );
        assert!(h.contains("aria-invalid=\"true\" aria-describedby=\"p&lt;w-err\""));
        assert!(h.contains("<span id=\"p&lt;w-err\" class=\"err ferr\">"));
        assert!(!h.contains("p<w"), "the name stays escaped");
        let ok = field_err(Locale::En, "login.password", "pw", "password", "", "", None);
        assert!(!ok.contains("aria-"));
        assert_eq!(
            ok,
            field(Locale::En, "login.password", "pw", "password", "", "")
        );
    }

    #[test]
    fn a_textarea_in_error_points_at_its_message() {
        let h = textarea_err(
            Locale::En,
            "login.username",
            "j<s",
            "",
            "required",
            Some("import.error.json"),
        );
        assert!(h.contains("aria-invalid=\"true\" aria-describedby=\"j&lt;s-err\">"));
        assert!(h.contains("</textarea></label><span id=\"j&lt;s-err\" class=\"err ferr\">"));
        assert!(!h.contains("j<s"));
        assert_eq!(
            textarea_err(Locale::En, "login.username", "n", "v", "", None),
            textarea(Locale::En, "login.username", "n", "v", "")
        );
    }

    #[test]
    fn an_empty_state_has_a_heading_a_sentence_and_a_link() {
        let h = empty_state(
            Locale::En,
            "servers.empty_title",
            "servers.empty",
            "/servers/new",
            "servers.add",
        );
        assert!(h.starts_with("<section class=\"empty\"><h2>"));
        assert!(h.contains("<p>No servers yet</p>"));
        assert!(h.contains("<a href=\"/servers/new\">Add a server</a>"));
    }

    #[test]
    fn every_table_sits_in_a_labelled_box_that_scrolls_by_keyboard() {
        let one = scroll_tables(Locale::En, "<h2>x</h2><table><tr><td>a</td></tr></table>");
        let label = esc(&t(Locale::En, "table.scroll"));
        assert_eq!(
            one,
            format!(
                "<h2>x</h2><div class=\"scroll\" role=\"region\" tabindex=\"0\" \
                 aria-label=\"{label}\"><table><tr><td>a</td></tr></table></div>"
            )
        );
        let two = scroll_tables(Locale::Ar, "<table></table><p>m</p><table></table>");
        assert_eq!(two.matches("class=\"scroll\"").count(), 2);
        assert_eq!(two.matches("</table></div>").count(), 2);
        assert_eq!(scroll_tables(Locale::En, "<p>none</p>"), "<p>none</p>");
        // The page applies it to the whole body, and the table element keeps its markup.
        let h = page_html(
            &Appearance::default(),
            Locale::En,
            "error.title",
            "",
            "<table><thead><tr><th scope=\"col\">a</th></tr></thead></table>",
        );
        assert!(
            h.contains("<table><thead><tr><th scope=\"col\">a</th></tr></thead></table></div>")
        );
    }

    #[test]
    fn the_search_box_hands_the_count_sentence_to_the_script() {
        let h = search_box(Locale::En);
        assert!(h.contains("data-count=\"{n} results\""));
        // The roles are added by the script, so the form without it stays a plain input.
        assert!(!h.contains("role=\"combobox\"") && !h.contains("aria-expanded"));
    }

    #[test]
    fn a_form_with_a_required_field_says_what_the_star_means() {
        let req = field(Locale::En, "login.username", "u", "text", "", "required");
        let opt = field(Locale::En, "login.username", "u", "text", "", "");
        let with = form_l(Locale::En, "/x", "tok", &req);
        assert!(with.contains("<p class=\"muted\">* required field</p>"));
        assert_eq!(with.matches("* required field").count(), 1);
        assert_eq!(
            form_l(Locale::En, "/x", "tok", &opt),
            form("/x", "tok", &opt)
        );
    }

    #[test]
    fn quiet_and_danger_buttons_carry_their_class_and_the_default_stays_plain() {
        assert!(submit(Locale::En, "login.submit").contains("<button type=\"submit\">"));
        assert!(submit_quiet(Locale::En, "login.submit").contains("class=\"quiet\""));
        assert!(submit_danger(Locale::En, "login.submit").contains("class=\"danger\""));
    }

    #[test]
    fn a_fieldset_has_a_legend() {
        let h = fieldset(Locale::En, "login.username", "<p>x</p>");
        assert!(h.starts_with("<fieldset><legend>"));
        assert!(h.ends_with("</legend><p>x</p></fieldset>"));
    }

    #[test]
    fn every_form_with_a_required_field_gets_the_note_once() {
        let one =
            "<form method=\"post\"><p><label>A<span class=\"req\"> *</span></label></p></form>";
        let plain = "<form method=\"get\"><p>no field</p></form>";
        let done = format!(
            "<form>{}<span class=\"req\"></span></form>",
            required_note(Locale::En)
        );
        let out = required_notes(Locale::En, &format!("{one}{plain}{done}"));
        let note = required_note(Locale::En);
        assert_eq!(out.matches(&note).count(), 2);
        assert!(out.starts_with(&format!("<form method=\"post\">{note}<p>")));
        assert!(out.contains(plain));
        assert_eq!(required_notes(Locale::En, plain), plain);
    }

    #[test]
    fn a_section_empty_state_links_only_for_a_role_that_can_add() {
        let with = empty_section(
            Locale::En,
            true,
            "servers.empty_title",
            "servers.empty",
            "#add-x",
            "servers.add",
        );
        assert!(with.starts_with("<section class=\"empty\"><h3>No servers</h3>"));
        assert!(with.contains("<a href=\"#add-x\">Add a server</a>"));
        let without = empty_section(
            Locale::En,
            false,
            "servers.empty_title",
            "servers.empty",
            "#add-x",
            "servers.add",
        );
        assert_eq!(without, "<p>No servers yet</p>");
        assert_eq!(
            anchored("add-x", "<form></form>"),
            "<div id=\"add-x\"><form></form></div>"
        );
    }

    #[test]
    fn hidden_field_is_escaped() {
        assert!(hidden("a", "\"><script>").contains("&quot;&gt;&lt;script&gt;"));
    }

    #[test]
    fn a_cut_list_says_how_many_it_shows() {
        assert_eq!(latest_note(Locale::En, 9, 10), "");
        assert!(latest_note(Locale::En, 10, 10).contains("latest 10"));
    }

    #[test]
    fn a_timestamp_is_utc_labelled_and_left_to_right() {
        let want = "<time dir=\"ltr\">2026-12-09 14:03 UTC</time>";
        for stamp in [
            "2026-12-09 14:03",
            "2026-12-09 14:03:59",
            "2026-12-09 14:03 UTC",
            "2026-12-09T14:03:59Z",
        ] {
            assert_eq!(time(stamp), want);
        }
        assert_eq!(time("-"), "-");
        assert_eq!(time("<b>"), "&lt;b&gt;");
    }
}

#[cfg(test)]
mod done_tests {
    use super::*;

    #[test]
    fn the_search_box_passes_a_singular_and_a_plural_count() {
        let html = search_box(Locale::En);
        assert!(html.contains("data-count=\"{n} results\""));
        assert!(html.contains("data-count-one=\"{n} result\""));
    }

    #[test]
    fn only_known_done_keys_are_shown() {
        let q = |v: &str| vec![("done".to_string(), v.to_string())];
        for key in DONE {
            for l in [Locale::En, Locale::Ar] {
                let shown = done_note(l, &q(key));
                assert!(
                    shown.contains("role=\"status\"") && !shown.contains(key),
                    "{key}"
                );
            }
        }
        for bad in ["<script>", "Your password was changed", "title", ""] {
            assert_eq!(done_note(Locale::En, &q(bad)), "", "{bad}");
        }
    }
}

#[cfg(test)]
mod csp_tests {
    use super::*;
    use crate::web::sidebar::SIDE_MARK;

    fn csp(r: &Response) -> &str {
        r.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
    }

    #[tokio::test]
    async fn a_page_allows_exactly_its_own_stylesheet() {
        let side = format!("{SIDE_MARK} aria-label=\"m\"></nav>");
        for (nav, title, scripted) in [
            ("", "error.title", false),
            (side.as_str(), "logs.title", true),
        ] {
            let r = page(Locale::En, StatusCode::OK, title, nav, "");
            let policy = csp(&r).to_owned();
            assert!(!policy.contains("unsafe-"), "{policy}");
            assert_eq!(
                policy.contains("script-src 'self'; connect-src 'self'"),
                scripted
            );
            let body = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
            let html = String::from_utf8_lossy(&body);
            let css = html
                .split_once("<style>")
                .unwrap()
                .1
                .split_once("</style>")
                .unwrap()
                .0;
            assert!(
                policy.contains(&format!("style-src {};", csp_hash(css))),
                "{policy}"
            );
            assert!(!html.contains(" style="), "{html}");
        }
    }
}
