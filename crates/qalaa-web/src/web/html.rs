//! Tiny server-side HTML helpers. Every dynamic value goes through `esc`.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::appearance::{Appearance, Density, Theme};
use qalaa_core::i18n::{Locale, t};

use super::sidebar::SIDE_MARK;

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

/// The default policy plus our own scripts, for pages that carry the sidebar.
const SIDE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; \
    connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The search form in the top bar. A plain GET form, so it works without script.
fn search_box(locale: Locale) -> String {
    let label = esc(&t(locale, "search.label"));
    format!(
        "<form method=\"get\" action=\"/search\" role=\"search\" class=\"srch\">\
         <input type=\"search\" id=\"q-box\" name=\"q\" maxlength=\"64\" autocomplete=\"off\" \
         aria-label=\"{label}\" placeholder=\"{ph}\"></form><script src=\"/search.js\"></script>",
        ph = esc(&t(locale, "search.placeholder")),
    )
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
         <title>{title} - {app}</title><style>{css}</style></head><body>{open}{side}<main>\
         <header><div><h1>{app}</h1></div>{bar}</header><h2>{title}</h2>{body}\
         <footer>{footer}</footer></main>{close}</body></html>",
        lang = locale.code(),
        dir = locale.dir(),
        title = esc(&t(locale, title_key)),
        css = crate::style::stylesheet(ap),
        footer = esc(&t(locale, "footer.status")),
    )
}

/// A full page. `nav` is pre-built HTML (already escaped) or empty.
pub fn page(
    locale: Locale,
    status: StatusCode,
    title_key: &str,
    nav: &str,
    body: &str,
) -> Response {
    let html = page_html(&super::appearance::current(), locale, title_key, nav, body);
    let mut r = (status, html).into_response();
    if nav.starts_with(SIDE_MARK) {
        // The sidebar script is a file of ours; the default policy allows no script at all.
        r.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(SIDE_CSP),
        );
    }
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
    fn the_shell_renders_the_chosen_appearance() {
        let ap = Appearance::new("#C2410C", "dark", "compact", "My <b>panel</b>").unwrap();
        let h = page_html(&ap, Locale::En, "error.title", "", "");
        assert!(h.contains("--accent:#c2410c;"));
        assert!(h.contains("data-theme=\"dark\""));
        assert!(h.contains("data-density=\"compact\""));
        assert!(h.contains("<h1>My &lt;b&gt;panel&lt;/b&gt;</h1>"));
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
        assert!(h.contains("</main></div>") && !h.contains("</h1></div><nav"));
        let bar = page_html(&ap, Locale::En, "error.title", "<nav>x</nav>", "");
        assert!(bar.contains("</div><nav>x</nav></header>") && !bar.contains("sidebar.js"));
    }

    #[test]
    fn hidden_field_is_escaped() {
        assert!(hidden("a", "\"><script>").contains("&quot;&gt;&lt;script&gt;"));
    }
}
