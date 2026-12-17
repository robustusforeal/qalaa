//! Minimal i18n: flat JSON catalogs for Arabic (default, RTL) and English.
//! See docs/decisions/0001-i18n-and-migrations.md for why there is no i18n crate.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// How a language counts. The form names are the suffixes of the plural keys, for example
/// `home.srv.ago.hours.few`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluralRule {
    /// one, two, few (3 to 10), many. The shipped Arabic and English catalogs carry these four.
    FourForms,
    /// one, other (French, German, Italian, Spanish, Portuguese).
    OneOther,
    /// one, few, many (Russian).
    Slavic,
    /// One form for every number (Japanese, Chinese).
    Single,
}

impl PluralRule {
    pub fn form(self, n: u64) -> &'static str {
        match self {
            PluralRule::FourForms => match n {
                1 => "one",
                2 => "two",
                3..=10 => "few",
                _ => "many",
            },
            PluralRule::OneOther => {
                if n == 1 {
                    "one"
                } else {
                    "other"
                }
            }
            PluralRule::Slavic => match (n % 10, n % 100) {
                (1, r) if r != 11 => "one",
                (2..=4, r) if !(12..=14).contains(&r) => "few",
                _ => "many",
            },
            PluralRule::Single => "other",
        }
    }
}

/// One row of the table of interface languages: everything that differs per language.
pub struct LocaleInfo {
    pub code: &'static str,
    /// The name of the language in itself, as the switcher shows it.
    pub endonym: &'static str,
    pub dir: &'static str,
    pub plural: PluralRule,
    /// The CSS font stack for `html[lang=code]`.
    pub font: &'static str,
    /// Primary language subtags that resolve to this row (`pt-BR` and `pt-PT` both give `pt`).
    pub accepts: &'static [&'static str],
    pub json: &'static str,
    /// Keys the catalog must keep carrying. `None` for the reference catalog.
    pub baseline: Option<&'static str>,
}

pub const AR_JSON: &str = include_str!("../locales/ar.json");
pub const EN_JSON: &str = include_str!("../locales/en.json");

/// Every interface language. Adding one is a row here, a `Locale` variant and a catalog file.
pub const LOCALES: [LocaleInfo; 2] = [
    LocaleInfo {
        code: "ar",
        endonym: "العربية",
        dir: "rtl",
        plural: PluralRule::FourForms,
        font: "'Segoe UI',Tahoma,'Geeza Pro','Noto Sans Arabic','Noto Naskh Arabic',system-ui,sans-serif",
        accepts: &["ar"],
        json: AR_JSON,
        baseline: Some(include_str!("../locales/baseline/ar.txt")),
    },
    LocaleInfo {
        code: "en",
        endonym: "English",
        dir: "ltr",
        plural: PluralRule::FourForms,
        font: "system-ui,-apple-system,'Segoe UI',Roboto,sans-serif",
        accepts: &["en"],
        json: EN_JSON,
        baseline: None,
    },
];

/// The language every other catalog falls back to, key by key.
pub const REFERENCE: Locale = Locale::En;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    Ar,
    En,
}

impl Locale {
    pub const ALL: [Locale; 2] = [Locale::Ar, Locale::En];

    fn index(self) -> usize {
        match self {
            Locale::Ar => 0,
            Locale::En => 1,
        }
    }

    pub fn info(self) -> &'static LocaleInfo {
        &LOCALES[self.index()]
    }

    pub fn code(self) -> &'static str {
        self.info().code
    }

    pub fn dir(self) -> &'static str {
        self.info().dir
    }

    pub fn endonym(self) -> &'static str {
        self.info().endonym
    }

    pub fn plural_form(self, n: u64) -> &'static str {
        self.info().plural.form(n)
    }

    /// The language with exactly this code, or none.
    pub fn from_code(code: &str) -> Option<Locale> {
        Locale::ALL.into_iter().find(|l| l.code() == code)
    }

    /// The best language for an `Accept-Language` header: highest quality first, in header
    /// order on a tie, matching on the primary subtag only.
    pub fn from_accept_language(header: &str) -> Option<Locale> {
        let mut tags: Vec<(f32, usize, &str)> = header
            .split(',')
            .enumerate()
            .filter_map(|(i, part)| {
                let mut it = part.split(';');
                let tag = it.next()?.trim();
                let q = it
                    .find_map(|p| p.trim().strip_prefix("q="))
                    .map_or(1.0, |v| v.trim().parse::<f32>().unwrap_or(0.0));
                (!tag.is_empty() && q > 0.0).then_some((q, i, tag))
            })
            .collect();
        tags.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        tags.into_iter().find_map(|(_, _, tag)| {
            let primary = tag.split('-').next().unwrap_or(tag).to_ascii_lowercase();
            Locale::ALL
                .into_iter()
                .find(|l| l.info().accepts.contains(&primary.as_str()))
        })
    }
}

pub type Catalog = BTreeMap<String, String>;

pub fn parse(json: &str) -> Result<Catalog, serde_json::Error> {
    serde_json::from_str(json)
}

/// The parsed catalogs, in `LOCALES` order. A file that does not parse is a build defect
/// that `every_catalog_parses` fails on; here it yields an empty catalog so the page still
/// renders from the reference language.
fn catalogs() -> &'static Vec<Catalog> {
    static C: OnceLock<Vec<Catalog>> = OnceLock::new();
    C.get_or_init(|| {
        LOCALES
            .iter()
            .map(|i| parse(i.json).unwrap_or_default())
            .collect()
    })
}

/// Looks a key up in the language, then in the reference language. A key in neither returns
/// the key itself so it is visible, and the key tests make sure that cannot ship.
pub fn t(locale: Locale, key: &str) -> String {
    let cats = catalogs();
    cats[locale.index()]
        .get(key)
        .or_else(|| cats[REFERENCE.index()].get(key))
        .cloned()
        .unwrap_or_else(|| key.to_owned())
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

    fn parsed(l: Locale) -> Catalog {
        let Ok(c) = parse(l.info().json) else {
            panic!("{} does not parse", l.code());
        };
        c
    }

    #[test]
    fn every_catalog_parses() {
        for l in Locale::ALL {
            if let Err(e) = parse(l.info().json) {
                panic!("locales/{}.json is not valid JSON: {e}", l.code());
            }
        }
    }

    #[test]
    fn every_locale_file_has_a_row_and_every_row_has_a_file() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("locales");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            panic!("cannot read {}", dir.display());
        };
        let mut files: Vec<String> = entries
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                name.strip_suffix(".json").map(str::to_owned)
            })
            .collect();
        files.sort();
        let mut rows: Vec<String> = LOCALES.iter().map(|i| i.code.to_owned()).collect();
        rows.sort();
        assert_eq!(files, rows);
        for (i, l) in Locale::ALL.into_iter().enumerate() {
            assert_eq!(l.index(), i, "{} is out of order in LOCALES", l.code());
        }
    }

    #[test]
    fn no_catalog_has_a_key_the_reference_lacks_or_an_empty_value() {
        let en = parsed(REFERENCE);
        for l in Locale::ALL {
            let c = parsed(l);
            let extra: Vec<&String> = c.keys().filter(|k| !en.contains_key(*k)).collect();
            assert!(
                extra.is_empty(),
                "{} has keys en.json lacks: {extra:?}",
                l.code()
            );
            assert!(c.values().all(|v| !v.trim().is_empty()), "{}", l.code());
        }
    }

    #[test]
    fn a_catalog_keeps_every_key_of_its_baseline() {
        for l in Locale::ALL {
            let Some(base) = l.info().baseline else {
                continue;
            };
            let c = parsed(l);
            let lost: Vec<&str> = base
                .lines()
                .map(str::trim)
                .filter(|k| !k.is_empty() && !c.contains_key(*k))
                .collect();
            assert!(lost.is_empty(), "{} lost keys: {lost:?}", l.code());
        }
    }

    #[test]
    fn a_key_only_the_reference_has_is_read_from_the_reference() {
        // No shipped catalog is incomplete, so the fallback is shown through a key that only
        // en.json could hold: the answer is never the bare key.
        for l in Locale::ALL {
            assert_ne!(t(l, "nav.language"), "nav.language");
        }
        assert_eq!(t(Locale::Ar, "no.such.key"), "no.such.key");
    }

    #[test]
    fn plural_rules_pick_the_forms_of_their_language() {
        assert_eq!(PluralRule::OneOther.form(1), "one");
        assert_eq!(PluralRule::OneOther.form(0), "other");
        assert_eq!(PluralRule::OneOther.form(5), "other");
        let ru = [1, 2, 5, 11, 12, 21, 22, 25, 100, 101, 111].map(|n| PluralRule::Slavic.form(n));
        assert_eq!(
            ru,
            [
                "one", "few", "many", "many", "many", "one", "few", "many", "many", "one", "many"
            ]
        );
        assert_eq!(PluralRule::Single.form(1), "other");
        assert_eq!(PluralRule::Single.form(7), "other");
        assert_eq!(Locale::Ar.plural_form(2), "two");
        assert_eq!(Locale::Ar.plural_form(11), "many");
    }

    #[test]
    fn codes_and_accept_language_resolve_to_known_languages_only() {
        assert_eq!(Locale::from_code("en"), Some(Locale::En));
        assert_eq!(Locale::from_code("EN"), None);
        assert_eq!(Locale::from_code("xx"), None);
        let al = Locale::from_accept_language;
        assert_eq!(al("en-US,en;q=0.9"), Some(Locale::En));
        assert_eq!(al("fr;q=0.9, ar;q=0.8"), Some(Locale::Ar));
        assert_eq!(al("ar;q=0.2, en;q=0.9"), Some(Locale::En));
        assert_eq!(al("en;q=0, ar"), Some(Locale::Ar));
        assert_eq!(al("fr-CA, de"), None);
        assert_eq!(al(""), None);
        assert_eq!(al("*"), None);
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
        let ar = parsed(Locale::Ar);
        let en = parsed(Locale::En);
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
