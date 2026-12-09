#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Every translation key literal used in the UI source must exist in both catalogs.
//! This is the "missing translation key" check that CI runs.

use qalaa_core::i18n::{AR_JSON, EN_JSON, parse};

fn key_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in src.split('"').skip(1).step_by(2) {
        let looks_like_key = part.contains('.')
            && part.chars().next().is_some_and(|c| c.is_ascii_lowercase())
            && part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '.' || c == '_');
        if looks_like_key {
            out.push(part.to_owned());
        }
    }
    out
}

#[test]
fn all_used_keys_exist_in_both_languages() {
    let ar = parse(AR_JSON).expect("ar parses");
    let en = parse(EN_JSON).expect("en parses");
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs"))
        .expect("read lib.rs");
    let keys = key_literals(&src);
    assert!(!keys.is_empty(), "scanner found no keys, it is broken");
    for k in keys {
        assert!(ar.contains_key(&k), "missing in ar.json: {k}");
        assert!(en.contains_key(&k), "missing in en.json: {k}");
    }
}

#[test]
fn scanner_flags_unknown_key() {
    assert_eq!(
        key_literals(r#"t(l, "no.such.key")"#),
        vec!["no.such.key".to_owned()]
    );
}
