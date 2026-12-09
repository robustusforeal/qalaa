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
    fn missing_key_is_visible() {
        assert_eq!(t(Locale::En, "no.such.key"), "no.such.key");
    }
}
