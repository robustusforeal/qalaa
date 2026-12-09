#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Every translation key literal used in the UI source must exist in both catalogs.
//! This is the "missing translation key" check that CI runs. It scans every source file
//! except the audit action names, which are not UI text.

use std::path::{Path, PathBuf};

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

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("read dir") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs")
            && p.file_name().is_some_and(|n| n != "actions.rs")
        {
            out.push(p);
        }
    }
}

#[test]
fn all_used_keys_exist_in_both_languages() {
    let ar = parse(AR_JSON).expect("ar parses");
    let en = parse(EN_JSON).expect("en parses");
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let mut seen = 0;
    for f in files {
        let src = std::fs::read_to_string(&f).expect("read source");
        for k in key_literals(&src) {
            seen += 1;
            assert!(
                ar.contains_key(&k),
                "missing in ar.json: {k} ({})",
                f.display()
            );
            assert!(
                en.contains_key(&k),
                "missing in en.json: {k} ({})",
                f.display()
            );
        }
    }
    assert!(seen > 20, "scanner found too few keys, it is broken");
}

#[test]
fn dynamic_role_keys_exist() {
    let ar = parse(AR_JSON).expect("ar parses");
    let en = parse(EN_JSON).expect("en parses");
    for r in ["owner", "admin", "viewer"] {
        assert!(ar.contains_key(&format!("role.{r}")) && en.contains_key(&format!("role.{r}")));
    }
}

#[test]
fn arabic_text_avoids_banned_marks() {
    let ar = parse(AR_JSON).expect("ar parses");
    for (k, v) in ar {
        assert!(
            !v.contains("--")
                && !v.contains("__")
                && !v.contains('\u{2014}')
                && !v.contains('\u{2013}'),
            "banned mark in {k}"
        );
    }
}

#[test]
fn scanner_flags_unknown_key() {
    assert_eq!(
        key_literals(r#"t(l, "no.such.key")"#),
        vec!["no.such.key".to_owned()]
    );
}
