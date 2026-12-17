//! `docs/configuration.md` must list every `QALAA_` variable the code reads. The source is
//! scanned for quoted names, so a new variable that nobody documented fails here.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The names inside `"QALAA_..."` literals. A longer message that merely mentions a name
/// is not a literal of this shape, and the test variables are left out.
fn quoted_names(src: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (at, _) in src.match_indices("\"QALAA_") {
        let rest = &src[at + 1..];
        let len = rest
            .find(|c: char| !matches!(c, 'A'..='Z' | '0'..='9' | '_'))
            .unwrap_or(rest.len());
        if rest[len..].starts_with('"') && !rest.starts_with("QALAA_TEST_") {
            names.insert(rest[..len].to_owned());
        }
    }
    names
}

/// `Secret::load("NAME")` also reads `NAME_FILE`.
fn secret_names(src: &str) -> BTreeSet<String> {
    src.match_indices("Secret::load(\"")
        .filter_map(|(at, m)| {
            let rest = &src[at + m.len()..];
            let (name, _) = rest.split_once('"')?;
            (!name.starts_with("QALAA_TEST_")).then(|| name.to_owned())
        })
        .collect()
}

/// The `QALAA_` names written as inline code in the page.
fn documented_names(doc: &str) -> BTreeSet<String> {
    doc.split('`')
        .filter(|s| {
            s.starts_with("QALAA_")
                && !s.ends_with('_')
                && s.chars().all(|c| matches!(c, 'A'..='Z' | '0'..='9' | '_'))
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_variable_the_code_reads_is_documented() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for krate in fs::read_dir(root.join("crates")).expect("crates dir") {
        let src = krate.expect("crate entry").path().join("src");
        if src.is_dir() {
            rust_files(&src, &mut files);
        }
    }
    let (mut wanted, mut secrets) = (BTreeSet::new(), BTreeSet::new());
    for f in &files {
        let text = fs::read_to_string(f).expect("read source");
        wanted.extend(quoted_names(&text));
        secrets.extend(secret_names(&text));
    }
    wanted.extend(secrets.iter().map(|s| format!("{s}_FILE")));
    assert!(
        wanted.len() > 20 && wanted.contains("QALAA_DATABASE_URL"),
        "the scan found {} names, so it is not reading the source",
        wanted.len()
    );

    let doc = fs::read_to_string(root.join("docs/configuration.md")).expect("configuration.md");
    let missing: Vec<&String> = wanted
        .iter()
        .filter(|n| !doc.contains(&format!("`{n}`")))
        .collect();
    assert!(
        missing.is_empty(),
        "docs/configuration.md does not list: {missing:?}"
    );

    // The other way round: nothing is documented that no code reads. The tests-only
    // variable is the one name the code does not read from `src`.
    let stale: Vec<String> = documented_names(&doc)
        .into_iter()
        .filter(|n| !wanted.contains(n) && n != "QALAA_TEST_DATABASE_URL")
        .collect();
    assert!(
        stale.is_empty(),
        "docs/configuration.md lists variables no code reads: {stale:?}"
    );
}
