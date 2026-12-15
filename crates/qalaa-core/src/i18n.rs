//! Minimal i18n: flat JSON catalogs for Arabic (default, RTL) and English.
//! See docs/decisions/0001-i18n-and-migrations.md for why there is no i18n crate.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    Ar,
    En,
}

impl Locale {
    pub fn code(self) -> &'static str {
        match self {
            Locale::Ar => "ar",
            Locale::En => "en",
        }
    }

    pub fn dir(self) -> &'static str {
        match self {
            Locale::Ar => "rtl",
            Locale::En => "ltr",
        }
    }

    pub fn other(self) -> Locale {
        match self {
            Locale::Ar => Locale::En,
            Locale::En => Locale::Ar,
        }
    }
}

pub const AR_JSON: &str = include_str!("../locales/ar.json");
pub const EN_JSON: &str = include_str!("../locales/en.json");

pub type Catalog = BTreeMap<String, String>;

pub fn parse(json: &str) -> Result<Catalog, serde_json::Error> {
    serde_json::from_str(json)
}

fn catalogs() -> &'static (Catalog, Catalog) {
    static C: OnceLock<(Catalog, Catalog)> = OnceLock::new();
    C.get_or_init(|| {
        (
            parse(AR_JSON).unwrap_or_default(),
            parse(EN_JSON).unwrap_or_default(),
        )
    })
}

/// Looks a key up. A missing key returns the key itself so it is visible, and the
/// parity test makes sure that cannot ship.
pub fn t(locale: Locale, key: &str) -> String {
    let (ar, en) = catalogs();
    let cat = match locale {
        Locale::Ar => ar,
        Locale::En => en,
    };
    cat.get(key).cloned().unwrap_or_else(|| key.to_owned())
}

/// Keys present in one catalog but not the other.
#[derive(Debug, PartialEq, Eq)]
pub struct Parity {
    pub missing_in_ar: BTreeSet<String>,
    pub missing_in_en: BTreeSet<String>,
}

impl Parity {
    pub fn is_ok(&self) -> bool {
        self.missing_in_ar.is_empty() && self.missing_in_en.is_empty()
    }
}

pub fn parity(ar: &Catalog, en: &Catalog) -> Parity {
    let a: BTreeSet<_> = ar.keys().cloned().collect();
    let e: BTreeSet<_> = en.keys().cloned().collect();
    Parity {
        missing_in_ar: e.difference(&a).cloned().collect(),
        missing_in_en: a.difference(&e).cloned().collect(),
    }
}

/// The `{name}` placeholders of one text. Only a brace pair around letters, digits and
/// underscores counts, so a stray brace in prose is not a placeholder.
pub fn placeholders(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut rest = text;
    while let Some(i) = rest.find('{') {
        rest = &rest[i + 1..];
        if let Some(j) = rest.find('}') {
            let name = &rest[..j];
            if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                out.insert(name.to_owned());
            }
        }
    }
    out
}

/// Keys present in both catalogs whose placeholders differ. A page would show a raw brace
/// or a wrong number in one language.
pub fn placeholder_mismatches(ar: &Catalog, en: &Catalog) -> Vec<String> {
    ar.iter()
        .filter_map(|(k, a)| {
            let e = en.get(k)?;
            (placeholders(a) != placeholders(e)).then(|| k.clone())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cat(pairs: &[(&str, &str)]) -> Catalog {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn parity_fails_when_key_missing_in_arabic() {
        let p = parity(&cat(&[("a", "x")]), &cat(&[("a", "x"), ("b", "y")]));
        assert!(!p.is_ok());
        assert!(p.missing_in_ar.contains("b"));
    }

    #[test]
    fn parity_fails_when_key_missing_in_english() {
        let p = parity(&cat(&[("a", "x"), ("b", "y")]), &cat(&[("a", "x")]));
        assert!(!p.is_ok());
        assert!(p.missing_in_en.contains("b"));
    }

    #[test]
    fn shipped_catalogs_have_parity_and_no_empty_values() {
        let ar = parse(AR_JSON).expect("ar.json parses");
        let en = parse(EN_JSON).expect("en.json parses");
        let p = parity(&ar, &en);
        assert!(p.is_ok(), "{p:?}");
        assert!(ar.values().chain(en.values()).all(|v| !v.trim().is_empty()));
    }

    #[test]
    fn placeholders_are_read_by_name() {
        let got: Vec<_> = placeholders("{n} of {pct}% and {n} {} { } {a-b} {x")
            .into_iter()
            .collect();
        assert_eq!(
            got,
            ["n", "pct"],
            "only a brace pair around a plain name counts"
        );
        assert!(placeholders("no braces").is_empty());
    }

    #[test]
    fn mismatched_placeholders_fail_with_the_key_name() {
        let ar = cat(&[
            ("same", "{n} x"),
            ("dropped", "x"),
            ("renamed", "{count}"),
            ("extra", "{a}{b}"),
        ]);
        let en = cat(&[
            ("same", "x {n}"),
            ("dropped", "{n} x"),
            ("renamed", "{n}"),
            ("extra", "{a}"),
        ]);
        assert_eq!(
            placeholder_mismatches(&ar, &en),
            ["dropped", "extra", "renamed"]
        );
        assert!(placeholder_mismatches(&cat(&[("k", "{n}")]), &cat(&[("k", "{n}")])).is_empty());
        // A key in one catalog only is the parity check's business, not this one's.
        assert!(placeholder_mismatches(&cat(&[("k", "{n}")]), &cat(&[])).is_empty());
    }

    #[test]
    fn shipped_catalogs_use_the_same_placeholders() {
        let ar = parse(AR_JSON).expect("ar.json parses");
        let en = parse(EN_JSON).expect("en.json parses");
        // Arabic has a singular and a dual that carry the count in the word itself ("منذ ساعة",
        // "منذ ساعتين"), so those two forms of the relative times leave out `{n}` on purpose.
        // Even there Arabic may only drop a placeholder, never add or rename one.
        let count_in_word = |k: &str| {
            k.starts_with("home.srv.ago.") && (k.ends_with(".one") || k.ends_with(".two"))
        };
        let bad: Vec<String> = placeholder_mismatches(&ar, &en)
            .into_iter()
            .filter(|k| {
                !(count_in_word(k) && placeholders(&ar[k]).is_subset(&placeholders(&en[k])))
            })
            .collect();
        assert!(
            bad.is_empty(),
            "placeholders differ between ar.json and en.json for: {bad:?}"
        );
    }

    #[test]
    fn missing_key_is_visible() {
        assert_eq!(t(Locale::En, "no.such.key"), "no.such.key");
    }
}
