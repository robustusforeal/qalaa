//! Tiny server-side HTML helpers. Every dynamic value goes through `esc`.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::i18n::{Locale, t};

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

/// A full page. `nav` is pre-built HTML (already escaped) or empty.
pub fn page(
    locale: Locale,
    status: StatusCode,
    title_key: &str,
    nav: &str,
    body: &str,
) -> Response {
    let html = format!(
        "<!DOCTYPE html><html lang=\"{lang}\" dir=\"{dir}\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title} - {app}</title><style>{css}</style></head><body><main>\
         <header><div><h1>{app}</h1></div>{nav}</header><h2>{title}</h2>{body}\
         <footer>{footer}</footer></main></body></html>",
        lang = locale.code(),
        dir = locale.dir(),
        title = esc(&t(locale, title_key)),
        app = esc(&t(locale, "app.name")),
        css = crate::CSS,
        footer = esc(&t(locale, "footer.status")),
    );
    let mut r = (status, html).into_response();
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

/// One labelled input. `kind` is a fixed literal chosen by the caller.
pub fn field(
    locale: Locale,
    label_key: &str,
    name: &str,
    kind: &str,
    value: &str,
    extra: &str,
) -> String {
    format!(
        "<p><label>{label}<br><input type=\"{kind}\" name=\"{name}\" value=\"{value}\" {extra}></label></p>",
        label = esc(&t(locale, label_key)),
        value = esc(value),
    )
}

pub fn textarea(locale: Locale, label_key: &str, name: &str, value: &str, extra: &str) -> String {
    format!(
        "<p><label>{label}<br><textarea name=\"{name}\" rows=\"6\" cols=\"60\" {extra}>{value}</textarea></label></p>",
        label = esc(&t(locale, label_key)),
        value = esc(value),
    )
}

pub fn submit(locale: Locale, key: &str) -> String {
    format!(
        "<p><button type=\"submit\">{}</button></p>",
        esc(&t(locale, key))
    )
}

pub fn form(action: &str, csrf: &str, inner: &str) -> String {
    format!(
        "<form method=\"post\" action=\"{}\" autocomplete=\"off\">{}{}</form>",
        esc(action),
        hidden("csrf", csrf),
        inner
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
    fn hidden_field_is_escaped() {
        assert!(hidden("a", "\"><script>").contains("&quot;&gt;&lt;script&gt;"));
    }
}
