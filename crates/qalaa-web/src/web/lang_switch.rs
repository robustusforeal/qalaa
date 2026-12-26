//! The language switcher: a plain GET form with a `select` of every interface language by
//! its own name. It works without script, and it keeps the page and the rest of the query.

use crate::html;
use crate::web::markup::Markup;
use qalaa_core::i18n::{Locale, t};

use crate::web::html::esc;

/// One `<option>` per interface language, by its own name, with `chosen` selected.
pub fn options(chosen: Locale) -> Markup {
    Locale::ALL
        .iter()
        .map(|o| {
            html!(
                "<option value=\"{code}\" lang=\"{code}\"{sel}>{name}</option>",
                code = o.code(),
                sel = if *o == chosen { " selected" } else { "" },
                name = esc(o.endonym()),
            )
        })
        .collect()
}

/// `path` is the page the form returns to (empty for "this document") and `query` the other
/// query pairs of the request, which travel as hidden fields so the page stays the same.
pub fn switcher(l: Locale, path: &str, query: &[(String, String)]) -> Markup {
    let options = options(l);
    let hidden: Markup = query
        .iter()
        .map(|(k, v)| {
            html!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                esc(k),
                esc(v)
            )
        })
        .collect::<Markup>();
    let action = if path.is_empty() {
        Markup::default()
    } else {
        html!(" action=\"{}\"", esc(path))
    };
    html!(
        "<form method=\"get\"{action} class=\"lang\">{hidden}\
         <label for=\"lang-sel\">{label}</label>\
         <select id=\"lang-sel\" name=\"lang\">{options}</select>\
         <button type=\"submit\">{apply}</button></form>",
        label = esc(&t(l, "nav.language")),
        apply = esc(&t(l, "nav.language_apply")),
        action = action,
        hidden = hidden,
        options = options,
    )
}

/// Plain links to `?lang=xx` for the public status page, which may carry no form (its policy
/// is `form-action 'none'`). The current language is marked.
pub fn links(l: Locale) -> Markup {
    let items: Markup = Locale::ALL
        .iter()
        .map(|o| {
            html!(
                " <a href=\"?lang={code}\" lang=\"{code}\" hreflang=\"{code}\"{cur}>{name}</a>",
                code = o.code(),
                cur = if *o == l {
                    " aria-current=\"true\""
                } else {
                    ""
                },
                name = esc(o.endonym()),
            )
        })
        .collect::<Markup>();
    html!("<p><small>{items}</small></p>", items = items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_public_links_name_every_language_and_hold_no_form() {
        let h = links(Locale::En);
        for o in Locale::ALL {
            assert!(h.contains(&format!("href=\"?lang={}\"", o.code())), "{h}");
        }
        assert!(h.contains("hreflang=\"en\" aria-current=\"true\""));
        assert!(!h.contains("<form"));
    }

    #[test]
    fn every_language_is_listed_by_its_own_name_and_the_current_one_is_selected() {
        let h = switcher(Locale::En, "/apps", &[]);
        for o in Locale::ALL {
            assert!(
                h.contains(&format!("<option value=\"{}\"", o.code())),
                "{h}"
            );
            assert!(h.contains(&*esc(o.endonym())), "{h}");
        }
        assert!(h.contains("<option value=\"en\" lang=\"en\" selected>"));
        assert!(!h.contains("<option value=\"ar\" lang=\"ar\" selected>"));
        assert!(h.contains("method=\"get\" action=\"/apps\""));
    }

    #[test]
    fn the_rest_of_the_query_is_kept_and_escaped() {
        let q = [
            ("q".to_owned(), "a\"b".to_owned()),
            ("page".to_owned(), "2".to_owned()),
        ];
        let h = switcher(Locale::Ar, "/search", &q);
        assert!(h.contains("<input type=\"hidden\" name=\"q\" value=\"a&quot;b\">"));
        assert!(h.contains("name=\"page\" value=\"2\""));
        assert!(!h.contains("a\"b"));
    }

    #[test]
    fn no_path_means_no_action_attribute() {
        assert!(!switcher(Locale::Ar, "", &[]).contains("action="));
    }
}
