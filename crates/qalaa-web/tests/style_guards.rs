#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Guards for the shared look: a button that removes or ends something is drawn as a
//! danger button, and the public pages take their colors from the stylesheet tokens.

use std::path::Path;

fn source(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("web")
        .join(name);
    let text = std::fs::read_to_string(&path).expect("read source");
    // Only the code of the page, never its test module.
    match text.find("#[cfg(test)]") {
        Some(i) => text[..i].to_owned(),
        None => text,
    }
}

/// Every place the key is used as a button label, with the text before it on the line.
fn uses(text: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    text.match_indices(&needle)
        .map(|(i, _)| {
            let start = text[..i].rfind('\n').map_or(0, |n| n + 1);
            text[start..i].to_owned()
        })
        .collect()
}

#[test]
fn destructive_buttons_are_danger_buttons() {
    let destructive = [
        ("servers.rs", "servers.remove"),
        ("domains.rs", "domains.remove"),
        ("registries.rs", "registries.remove"),
        ("monitoring.rs", "monitoring.rule.delete"),
        ("jobs.rs", "jobs.delete"),
        ("secrets.rs", "secrets.delete"),
        ("tokens.rs", "tokens.revoke"),
        ("sessions.rs", "sessions.end"),
        ("sessions.rs", "sessions.end_others"),
        ("alerts_page.rs", "channel.delete"),
        ("alerts_page.rs", "webhook.delete"),
        ("databases.rs", "databases.delete.submit"),
        ("backups.rs", "backups.remove"),
    ];
    for (file, key) in destructive {
        // The label handed to the confirm step is not a button of its own: that step always
        // draws it as a danger button.
        let text = source(file);
        let mut parts = text.split("confirm::ask(");
        let mut buttons = parts.next().unwrap_or_default().to_owned();
        for call in parts {
            buttons.push_str(call.splitn(3, ',').nth(2).unwrap_or_default());
        }
        let found = uses(&buttons, key);
        assert!(!found.is_empty(), "{file} no longer uses {key}");
        for before in found {
            assert!(
                before.contains("submit_danger("),
                "{file}: {key} is not a danger button"
            );
        }
    }
}

#[test]
fn the_dismiss_button_is_quiet() {
    let found = uses(&source("home.rs"), "home.dismiss");
    assert_eq!(found.len(), 1);
    assert!(found[0].contains("submit_quiet("));
}

/// A `#` followed by six hex digits that do not continue into a longer word.
fn has_hex_color(text: &str) -> bool {
    text.match_indices('#').any(|(i, _)| {
        let rest = &text[i + 1..];
        let hex = rest.chars().take_while(char::is_ascii_hexdigit).count();
        hex == 6 && !rest[6..].starts_with(|c: char| c.is_ascii_alphanumeric())
    })
}

#[test]
fn the_public_status_page_and_the_demo_banner_have_no_color_of_their_own() {
    for file in ["status.rs", "demo.rs"] {
        assert!(
            !has_hex_color(&source(file)),
            "{file} holds a color literal"
        );
    }
    assert!(has_hex_color("a { color: #0a7d33; }"));
    assert!(!has_hex_color("<a href=\"#main\">"));
}

#[test]
fn every_listed_page_renders_its_timestamps_through_the_one_helper() {
    for (file, call) in [
        ("sessions.rs", "time(&s.created_at)"),
        ("sessions.rs", "time(&s.last_seen_at)"),
        ("tokens.rs", "time(&item.created_at)"),
        ("apps.rs", "time(&d.created_at)"),
        ("rollback.rs", "time(&d.created_at)"),
        ("secrets.rs", "time(changed.get(n)"),
        ("builds.rs", "time(&b.created_at)"),
        ("previews.rs", "time(&p.updated)"),
        ("backups.rs", "time(&when(b.created_at))"),
        ("activity.rs", "time(&r.at)"),
        ("monitoring.rs", "time(&utc_text(r.at))"),
    ] {
        assert!(source(file).contains(call), "{file}: {call}");
    }
}
