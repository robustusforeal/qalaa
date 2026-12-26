//! The sidebar: links grouped into sections, one icon each, the current page marked, and a
//! small block at the bottom. Pure functions over the role and the path, so the grouping and
//! the role rules are tested without a server. Works without JavaScript; only collapsing to
//! icons needs `assets/sidebar.js`.

use crate::html;
use crate::web::markup::Markup;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use qalaa_core::auth::policy::{self, Action};
use qalaa_core::i18n::{Locale, t};
use qalaa_core::role::Role;

use crate::web::html::esc;

const SIDEBAR_JS: &str = include_str!("../../assets/sidebar.js");

/// The page shell looks for this to know a sidebar was built.
pub const SIDE_MARK: &str = "<nav class=\"side\"";

/// Where the Help link goes: the docs folder of the project.
const HELP_URL: &str = "https://github.com/robustusforeal/qalaa/tree/main/docs";

struct Link {
    href: &'static str,
    key: &'static str,
    icon: &'static str,
    /// The action the page itself requires. `None` means every signed-in user.
    needs: Option<Action>,
    /// More paths that belong to this link, matched by whole segment.
    also: &'static [&'static str],
}

struct Group {
    id: &'static str,
    key: &'static str,
    links: &'static [Link],
}

static HOME: Link = Link {
    href: "/home",
    key: "nav.home",
    icon: "M3 11l9-8 9 8M5 10v10h14V10",
    needs: Some(Action::ViewServers),
    also: &[],
};

static GROUPS: [Group; 4] = [
    Group {
        id: "servers",
        key: "side.servers",
        links: &[
            Link {
                href: "/",
                key: "nav.servers",
                icon: "M3 4h18v6H3zM3 14h18v6H3zM7 7h.01M7 17h.01",
                needs: Some(Action::ViewServers),
                also: &["/servers"],
            },
            Link {
                href: "/terminal",
                key: "nav.terminal",
                icon: "M4 5h16v14H4zM8 10l3 2-3 2M13 15h3",
                needs: Some(Action::OpenTerminal),
                also: &[],
            },
            Link {
                href: "/terminal-sessions",
                key: "side.terminal_sessions",
                icon: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2",
                needs: Some(Action::OpenTerminal),
                also: &[],
            },
            Link {
                href: "/backups",
                key: "nav.backups",
                icon: "M3 4h18v4H3zM5 8v12h14V8M10 12h4",
                needs: Some(Action::ViewBackups),
                also: &[],
            },
        ],
    },
    Group {
        id: "deploy",
        key: "side.deploy",
        links: &[
            Link {
                href: "/apps",
                key: "nav.apps",
                icon: "M12 3l9 5-9 5-9-5zM3 13l9 5 9-5",
                needs: Some(Action::ViewApps),
                also: &[],
            },
            Link {
                href: "/apps/templates",
                key: "side.templates",
                icon: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
                needs: Some(Action::ManageApps),
                also: &[],
            },
            Link {
                href: "/apps/import",
                key: "side.import",
                icon: "M12 3v12M7 10l5 5 5-5M4 20h16",
                needs: Some(Action::ManageApps),
                also: &[],
            },
            Link {
                href: "/databases",
                key: "side.databases",
                icon: "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6",
                needs: Some(Action::ViewApps),
                also: &[],
            },
            Link {
                href: "/stacks",
                key: "nav.stacks",
                icon: "M12 3l9 4.5-9 4.5-9-4.5zM3 12l9 4.5 9-4.5M3 16.5l9 4.5 9-4.5",
                needs: Some(Action::ViewApps),
                also: &[],
            },
            Link {
                href: "/projects",
                key: "nav.projects",
                icon: "M3 7h6l2 2h10v10H3zM3 7V5h6l2 2",
                needs: Some(Action::ViewApps),
                also: &[],
            },
            Link {
                href: "/registries",
                key: "nav.registries",
                icon: "M12 2l9 5v10l-9 5-9-5V7zM12 12l9-5M12 12v10M12 12L3 7",
                needs: Some(Action::ViewApps),
                also: &[],
            },
        ],
    },
    Group {
        id: "observe",
        key: "side.observe",
        links: &[
            Link {
                href: "/monitoring",
                key: "nav.monitoring",
                icon: "M3 12h4l3-8 4 16 3-8h4",
                needs: Some(Action::ViewMonitoring),
                also: &[],
            },
            Link {
                href: "/status",
                key: "side.status",
                icon: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM8 12l3 3 5-6",
                needs: Some(Action::ViewMonitoring),
                also: &[],
            },
            Link {
                href: "/activity",
                key: "nav.activity",
                icon: "M4 6h16M4 12h16M4 18h10",
                needs: Some(Action::ViewLogs),
                also: &[],
            },
            Link {
                href: "/logs/search",
                key: "nav.logsearch",
                icon: "M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-6-6M7 8h6M7 12h4",
                needs: Some(Action::ViewLogs),
                also: &[],
            },
            Link {
                href: "/alerts",
                key: "nav.alerts",
                icon: "M6 9a6 6 0 0 1 12 0c0 6 2 7 2 7H4s2-1 2-7M10 20a2 2 0 0 0 4 0",
                needs: Some(Action::ManageAlerts),
                also: &[],
            },
            Link {
                href: "/integrations/webhooks",
                key: "nav.webhooks",
                icon: "M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1",
                needs: Some(Action::ManageAlerts),
                also: &[],
            },
        ],
    },
    Group {
        id: "settings",
        key: "side.settings",
        links: &[
            Link {
                href: "/users",
                key: "nav.users",
                icon: "M16 20v-2a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v2M9.5 10a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7M21 20v-2a4 4 0 0 0-3-3.9M16 3.1a3.5 3.5 0 0 1 0 6.8",
                needs: Some(Action::ManageUsers),
                also: &[],
            },
            Link {
                href: "/settings/appearance",
                key: "nav.appearance",
                icon: "M12 3a9 9 0 1 0 0 18c1.5 0 2-1 2-2s-1-1.5-1-2.5 1-1.5 2.5-1.5H18a3 3 0 0 0 3-3c0-5-4-9-9-9z",
                needs: Some(Action::ManageAppearance),
                also: &[],
            },
            Link {
                href: "/settings/oidc",
                key: "nav.oidc",
                icon: "M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6zM9 12l2 2 4-4",
                needs: Some(Action::ManageOidc),
                also: &[],
            },
            Link {
                href: "/settings/dns",
                key: "nav.dns",
                icon: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M7 8h10M7 16h10",
                needs: Some(Action::ManageDns),
                also: &[],
            },
            Link {
                href: "/settings/update",
                key: "nav.update",
                icon: "M12 3v12M7 8l5-5 5 5M4 20h16",
                needs: Some(Action::ManageUpdates),
                also: &[],
            },
            Link {
                href: "/settings/tokens",
                key: "nav.tokens",
                icon: "M15 7a4 4 0 1 1-3 6.6L4 21v-3h3v-3h3l1.4-1.4A4 4 0 0 1 15 7z",
                needs: Some(Action::ManageTokens),
                also: &[],
            },
            Link {
                href: "/settings/sessions",
                key: "nav.sessions",
                icon: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
                needs: None,
                also: &[],
            },
            Link {
                href: "/settings/password",
                key: "nav.password",
                icon: "M6 11h12v9H6zM8 11V8a4 4 0 1 1 8 0v3",
                needs: None,
                also: &[],
            },
            Link {
                href: "/settings/2fa",
                key: "nav.two_factor",
                icon: "M7 3h10v18H7zM11 18h2",
                needs: None,
                also: &[],
            },
            Link {
                href: "/settings/language",
                key: "nav.language_page",
                icon: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
                needs: None,
                also: &[],
            },
        ],
    },
];

const ICON_SETUP: &str = "M4 6l2 2 3-3M12 7h8M4 14l2 2 3-3M12 15h8";
const ICON_HELP: &str =
    "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 17h.01";
const ICON_OUT: &str = "M9 4H5v16h4M16 8l4 4-4 4M20 12H9";
const ICON_FOLD: &str = "M15 6l-6 6 6 6";

fn icon(path: &'static str, class: &'static str) -> Markup {
    html!(
        "<svg class=\"{class}\" viewBox=\"0 0 24 24\" width=\"20\" height=\"20\" fill=\"none\" \
         stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" \
         aria-hidden=\"true\" focusable=\"false\"><path d=\"{path}\"/></svg>",
        class = class,
        path = path
    )
}

fn visible(l: &Link, role: Role) -> bool {
    l.needs.is_none_or(|a| policy::allowed(role, a))
}

/// A path belongs to a link when it equals the link or sits below it, by whole segment, so
/// `/apps/7` is under `/apps` but `/apps-x` is not. The root link only matches itself and
/// its `also` paths.
fn under(path: &str, base: &str) -> bool {
    base != "/"
        && path
            .strip_prefix(base)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn all_links() -> impl Iterator<Item = &'static Link> {
    std::iter::once(&HOME).chain(GROUPS.iter().flat_map(|g| g.links.iter()))
}

/// The href of the link that owns `path`: the longest match wins, so `/apps/templates`
/// is not also `/apps`.
fn current<'a>(path: &str, links: impl Iterator<Item = &'a Link>) -> Option<&'a str> {
    links
        .flat_map(|l| {
            std::iter::once(l.href)
                .chain(l.also.iter().copied())
                .filter(|b| path == *b || under(path, b))
                .map(move |b| (b.len(), l.href))
        })
        .max_by_key(|(n, _)| *n)
        .map(|(_, h)| h)
}

fn link_html(l: &Link, locale: Locale, now: Option<&str>) -> Markup {
    let label = esc(&t(locale, l.key));
    let cur = if now == Some(l.href) {
        " aria-current=\"page\""
    } else {
        ""
    };
    html!(
        "<li><a href=\"{}\"{cur} title=\"{label}\">{}<span class=\"lbl\">{label}</span></a></li>",
        l.href,
        icon(l.icon, "ic"),
        cur = cur,
        label = label,
    )
}

/// The whole sidebar for a signed-in user. It begins with `SIDE_MARK`. The language form
/// keeps `query`, the other query pairs of the page.
pub fn render_with(
    locale: Locale,
    role: Role,
    path: &str,
    query: &[(String, String)],
    setup_left: usize,
    csrf: &str,
) -> Markup {
    let now = current(path, all_links().filter(|l| visible(l, role)));
    let mut groups = Markup::default();
    for g in &GROUPS {
        let items: Markup = g
            .links
            .iter()
            .filter(|l| visible(l, role))
            .map(|l| link_html(l, locale, now))
            .collect::<Markup>();
        if items.is_empty() {
            continue;
        }
        groups.push(html!(
            "<div class=\"grp\" role=\"group\" aria-labelledby=\"g-{id}\">\
             <p class=\"gh\" id=\"g-{id}\"><span class=\"lbl\">{}</span></p><ul>{items}</ul></div>",
            esc(&t(locale, g.key)),
            id = g.id,
            items = items,
        ));
    }
    let badge = if setup_left > 0 {
        html!(
            "<span class=\"badge\">{setup_left}<span class=\"sr\"> {}</span></span>",
            esc(&t(locale, "side.steps_left")),
            setup_left = setup_left
        )
    } else {
        Markup::default()
    };
    let setup = esc(&t(locale, "home.setup"));
    let help = esc(&t(locale, "side.help"));
    let lang = crate::web::lang_switch::switcher(locale, path, query);
    html!(
        "{SIDE_MARK} aria-label=\"{label}\">\
         <button type=\"button\" id=\"side-toggle\" class=\"fold\" hidden aria-expanded=\"true\" aria-controls=\"side-body\">\
         {fold}<span class=\"lbl\">{toggle}</span></button>\
         <div id=\"side-body\"><ul class=\"top\">{home}</ul>{groups}</div>\
         <div class=\"foot\"><ul>\
         <li><a href=\"/home#setup\" title=\"{setup}\">{i_setup}<span class=\"lbl\">{setup}</span>{badge}</a></li>\
         <li><a href=\"{HELP_URL}\" rel=\"noopener noreferrer\" target=\"_blank\" title=\"{help}\">{i_help}<span class=\"lbl\">{help}</span></a></li>\
         <li>{lang}</li></ul>\
         <form method=\"post\" action=\"/logout\" class=\"out\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><button type=\"submit\" title=\"{out}\">{i_out}<span class=\"lbl\">{out}</span></button></form>\
         </div></nav>",
        label = esc(&t(locale, "side.label")),
        toggle = esc(&t(locale, "side.toggle")),
        fold = icon(ICON_FOLD, "ic fold-ic"),
        home = link_html(&HOME, locale, now),
        i_setup = icon(ICON_SETUP, "ic"),
        i_help = icon(ICON_HELP, "ic"),
        i_out = icon(ICON_OUT, "ic"),
        csrf = esc(csrf),
        out = esc(&t(locale, "nav.logout")),
        SIDE_MARK = SIDE_MARK,
        groups = groups,
        setup = setup,
        badge = badge,
        HELP_URL = HELP_URL,
        help = help,
        lang = lang,
    )
}

/// The pages this role may open whose label holds `q`, as `(href, label)` in sidebar order.
/// Same list and same permission test as the sidebar itself.
pub fn page_hits(locale: Locale, role: Role, q: &str) -> Vec<(&'static str, String)> {
    all_links()
        .filter(|l| visible(l, role))
        .map(|l| (l.href, t(locale, l.key)))
        .filter(|(_, label)| qalaa_core::search::matches(label, q))
        .collect()
}

pub async fn script_get() -> Response {
    let mut r = SIDEBAR_JS.into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/javascript; charset=utf-8"),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(locale: Locale, role: Role, path: &str, setup_left: usize, csrf: &str) -> Markup {
        render_with(locale, role, path, &[], setup_left, csrf)
    }
    use std::collections::HashSet;

    fn hrefs() -> Vec<&'static str> {
        all_links().map(|l| l.href).collect()
    }

    #[test]
    fn page_hits_match_the_localized_label_and_respect_the_role() {
        let en = page_hits(Locale::En, Role::Owner, "SERV");
        assert!(en.iter().any(|(h, _)| *h == "/"));
        let ar = page_hits(Locale::Ar, Role::Owner, "التطبيقات");
        assert!(ar.iter().any(|(h, _)| *h == "/apps"));
        assert!(
            page_hits(Locale::En, Role::Owner, "users")
                .iter()
                .any(|(h, _)| *h == "/users")
        );
        for role in [Role::Viewer, Role::Admin] {
            assert!(
                !page_hits(Locale::En, role, "users")
                    .iter()
                    .any(|(h, _)| *h == "/users")
            );
        }
        assert!(page_hits(Locale::En, Role::Owner, "zzzz").is_empty());
    }

    #[test]
    fn every_page_is_in_exactly_one_group() {
        let h = hrefs();
        let uniq: HashSet<_> = h.iter().collect();
        assert_eq!(uniq.len(), h.len(), "a link appears twice: {h:?}");
        for g in &GROUPS {
            assert!(!g.links.is_empty(), "{} is empty", g.id);
        }
        for must in [
            "/",
            "/apps",
            "/apps/templates",
            "/apps/import",
            "/registries",
            "/backups",
            "/monitoring",
            "/status",
            "/activity",
            "/alerts",
            "/integrations/webhooks",
            "/users",
            "/terminal",
            "/terminal-sessions",
            "/settings/appearance",
            "/settings/tokens",
            "/settings/sessions",
            "/settings/password",
            "/settings/2fa",
            "/settings/language",
            "/home",
            "/databases",
        ] {
            assert!(h.contains(&must), "{must} is not in the sidebar");
        }
    }

    #[test]
    fn every_link_points_at_a_registered_route() {
        let routes = concat!(
            include_str!(concat!("mod", ".rs")),
            include_str!(concat!("apps/mod", ".rs")),
            include_str!(concat!("deploys/mod", ".rs")),
            include_str!(concat!("domains/mod", ".rs")),
            include_str!(concat!("servers/mod", ".rs")),
            include_str!(concat!("backups/mod", ".rs")),
            include_str!(concat!("monitoring/mod", ".rs")),
            include_str!(concat!("auth/mod", ".rs")),
            include_str!(concat!("settings/mod", ".rs")),
            include_str!(concat!("home/mod", ".rs")),
        );
        for h in hrefs() {
            assert!(routes.contains(&format!("\"{h}\"")), "{h} has no route");
        }
    }

    #[test]
    fn every_text_key_exists_in_both_languages() {
        let mut keys: Vec<&str> = vec![
            "side.label",
            "side.toggle",
            "side.help",
            "side.steps_left",
            "home.setup",
            "nav.language",
            "nav.language_apply",
            "nav.logout",
        ];
        keys.extend(all_links().map(|l| l.key));
        keys.extend(GROUPS.iter().map(|g| g.key));
        for k in keys {
            for l in [Locale::En, Locale::Ar] {
                assert_ne!(t(l, k), k, "{k} missing in {l:?}");
            }
        }
    }

    #[test]
    fn an_icon_is_drawn_for_every_link() {
        assert!(all_links().all(|l| !l.icon.is_empty()));
        let h = render(Locale::En, Role::Owner, "/home", 0, "c");
        assert_eq!(h.matches("class=\"ic\"").count(), hrefs().len() + 3);
    }

    #[test]
    fn a_viewer_gets_no_link_the_role_cannot_open() {
        let h = render(Locale::En, Role::Viewer, "/home", 0, "c");
        for hidden in [
            "/users",
            "/alerts",
            "/integrations/webhooks",
            "/activity",
            "/terminal",
            "/settings/tokens",
            "/settings/appearance",
            "/settings/dns",
            "/apps/import",
            "/apps/templates",
        ] {
            assert!(!h.contains(&format!("href=\"{hidden}\"")), "{hidden}");
        }
        for shown in [
            "/",
            "/apps",
            "/backups",
            "/monitoring",
            "/settings/sessions",
            "/settings/password",
            "/settings/2fa",
            "/settings/language",
        ] {
            assert!(h.contains(&format!("href=\"{shown}\"")), "{shown}");
        }
        let o = render(Locale::En, Role::Owner, "/home", 0, "c");
        for h2 in hrefs() {
            assert!(o.contains(&format!("href=\"{h2}\"")), "{h2}");
        }
    }

    #[test]
    fn the_current_page_is_the_longest_match_and_only_one() {
        let at = |p: &str| {
            let h = render(Locale::En, Role::Owner, p, 0, "c");
            assert_eq!(h.matches("aria-current").count(), 1, "{p}");
            let i = h.find("aria-current").unwrap();
            let start = h[..i].rfind("href=\"").unwrap() + 6;
            h[start..i]
                .trim_end_matches(' ')
                .trim_end_matches('"')
                .to_owned()
        };
        assert_eq!(at("/apps"), "/apps");
        assert_eq!(at("/apps/12"), "/apps");
        assert_eq!(at("/apps/templates"), "/apps/templates");
        assert_eq!(at("/terminal-sessions/5"), "/terminal-sessions");
        assert_eq!(at("/terminal/3/web"), "/terminal");
        assert_eq!(at("/servers/new"), "/");
        assert_eq!(at("/"), "/");
        assert_eq!(at("/settings/sessions"), "/settings/sessions");
        let none = render(Locale::En, Role::Owner, "/nowhere", 0, "c");
        assert!(!none.contains("aria-current"));
    }

    #[test]
    fn the_setup_block_shows_the_steps_left_only_when_there_are_some() {
        let some = render(Locale::En, Role::Admin, "/home", 3, "c");
        assert!(some.contains("<span class=\"badge\">3<span class=\"sr\"> steps left"));
        let none = render(Locale::En, Role::Admin, "/home", 0, "c");
        assert!(!none.contains("badge"));
        assert!(none.contains("href=\"/home#setup\""));
    }

    #[test]
    fn the_shell_marker_the_csrf_and_the_help_link_are_in_place() {
        let h = render(Locale::Ar, Role::Owner, "/home", 0, "a\"b");
        assert!(h.starts_with(SIDE_MARK));
        assert!(h.contains("name=\"csrf\" value=\"a&quot;b\""));
        assert!(h.contains("rel=\"noopener noreferrer\""));
        assert!(h.contains("<select id=\"lang-sel\" name=\"lang\">"));
        assert!(h.contains("id=\"side-toggle\" class=\"fold\" hidden"));
    }
}
