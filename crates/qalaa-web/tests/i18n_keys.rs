#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Every translation key literal used in the UI source must exist in both catalogs.
//! This is the "missing translation key" check that CI runs. It scans every source file
//! except the audit action names, which are not UI text.

use std::collections::BTreeSet;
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

/// Catalog keys the pages build at run time (`format!("jobs.code.{code}")`), so no source
/// holds them as one literal. Each entry is a prefix; `ops_guards.rs` checks that the
/// run-time keys exist. Add a prefix here only when code really builds keys from it.
const DYNAMIC_PREFIXES: &[&str] = &[
    "delivery.result.",
    "done.",
    "delivery.via.",
    "terminal.reason.",
    "monitoring.mute.minutes.",
    "backups.code.",
    "backups.drill.",
    "backups.kind.",
    "backups.status.",
    "backups.trigger.",
    "builds.code.",
    "builds.deploy.",
    "builds.migration.",
    "builds.status.",
    "channel.kind.",
    "cleanup.code.",
    "cleanup.schedule.",
    "databases.code.",
    "databases.engine.",
    "databases.status.",
    "deploy.code.",
    "deploy.status.",
    "health.expect.",
    "home.srv.ago.",
    "hooks.event.",
    "hooks.status.",
    "jobs.code.",
    "jobs.status.",
    "jobs.trigger.",
    "logsearch.range.",
    "metric.",
    "recover.code.",
    "recover.state.",
    "recover.step.",
    "recover.step_status.",
    "restore.status.",
    "role.",
    "security.check.",
    "security.fix.",
    "security.status.",
    "security.unknown.",
    "sessions.",
    "template.",
    "update.code.",
    "update.signature.",
    "usage.range.",
];

/// Any quoted text that looks like a key, from every quote-delimited piece (not only the
/// odd ones) and with digits allowed. Looser than `key_literals` on purpose: a stray
/// match only hides an unused key, it never invents one.
fn mentioned_keys(src: &str, out: &mut BTreeSet<String>) {
    for part in src.split('"') {
        let shaped = part.contains('.')
            && part.starts_with(|c: char| c.is_ascii_lowercase())
            && part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_');
        if shaped {
            out.insert(part.to_owned());
        }
    }
}

/// A key left in the catalogs after its page was removed only makes the files grow.
#[test]
fn no_catalog_key_is_left_unused() {
    let en = parse(EN_JSON).expect("en parses");
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for c in std::fs::read_dir(&crates).expect("crates dir") {
        let src = c.expect("entry").path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let mut used = BTreeSet::new();
    for f in files {
        mentioned_keys(
            &std::fs::read_to_string(&f).expect("read source"),
            &mut used,
        );
    }
    let unused: Vec<&String> = en
        .keys()
        .filter(|k| !used.contains(*k) && !DYNAMIC_PREFIXES.iter().any(|p| k.starts_with(p)))
        .collect();
    assert!(
        unused.is_empty(),
        "keys no source mentions (remove them from both catalogs, or add the prefix to \
         DYNAMIC_PREFIXES if code builds them at run time): {unused:#?}"
    );
}

#[test]
fn every_dynamic_prefix_still_matches_a_key() {
    let en = parse(EN_JSON).expect("en parses");
    for p in DYNAMIC_PREFIXES {
        assert!(
            en.keys().any(|k| k.starts_with(p)),
            "{p} matches no key: drop it"
        );
    }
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
