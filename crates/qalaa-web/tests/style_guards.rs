#![allow(clippy::expect_used, clippy::unwrap_used)]
//! Guards for the shared look: a button that removes or ends something is drawn as a
//! danger button, and the public pages take their colors from the stylesheet tokens.

use std::path::Path;

fn source(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("web")
        .join(name);
    // A page split into a folder is read whole.
    let files = if path.exists() {
        vec![path]
    } else {
        std::fs::read_dir(path.with_extension(""))
            .expect("the page's folder")
            .map(|e| e.expect("entry").path())
            .collect()
    };
    files
        .iter()
        .map(|p| {
            let text = std::fs::read_to_string(p).expect("read source");
            // Only the code of the page, never its test module.
            text.split("#[cfg(test)]")
                .next()
                .unwrap_or_default()
                .to_owned()
        })
        .collect()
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
        ("servers/server_pages.rs", "servers.remove"),
        ("domains/domain_pages.rs", "domains.remove"),
        ("apps/registries.rs", "registries.remove"),
        ("monitoring/monitoring_pages.rs", "monitoring.rule.delete"),
        ("apps/jobs.rs", "jobs.delete"),
        ("apps/secrets.rs", "secrets.delete"),
        ("auth/tokens.rs", "tokens.revoke"),
        ("auth/sessions.rs", "sessions.end"),
        ("auth/sessions.rs", "sessions.end_others"),
        ("monitoring/alerts_page.rs", "channel.delete"),
        ("monitoring/alerts_page.rs", "webhook.delete"),
        ("backups/databases.rs", "databases.delete.submit"),
        ("backups/backup_pages.rs", "backups.remove"),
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
    let found = uses(&source("home/home_page.rs"), "home.dismiss");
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
    for file in ["monitoring/status.rs", "demo.rs"] {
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
        ("auth/sessions.rs", "time(&s.created_at)"),
        ("auth/sessions.rs", "time(&s.last_seen_at)"),
        ("auth/tokens.rs", "time(&item.created_at)"),
        ("apps/app_pages.rs", "time(&d.created_at)"),
        ("deploys/rollback.rs", "time(&d.created_at)"),
        ("apps/secrets.rs", "time(changed.get(n)"),
        ("deploys/builds.rs", "time(&b.created_at)"),
        ("deploys/previews.rs", "time(&p.updated)"),
        ("backups/backup_pages.rs", "time(&when(b.created_at))"),
        ("monitoring/activity.rs", "time(&r.at)"),
        ("monitoring/monitoring_pages.rs", "time(&utc_text(r.at))"),
    ] {
        assert!(source(file).contains(call), "{file}: {call}");
    }
}
