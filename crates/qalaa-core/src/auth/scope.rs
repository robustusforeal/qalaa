//! Permissions per app. A user without a limit keeps today's behaviour; a limited user
//! reaches only the chosen apps, and only the page families that are safe to filter. Every
//! other page is refused. The rule is deny by default: a page added later is closed to a
//! limited user until it is named in `check_path`, so a route that forgets the limit fails
//! closed instead of leaking another app.

use uuid::Uuid;

/// The apps a user may reach. `Unlimited` is the default and the only state an Owner has.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AppScope {
    #[default]
    Unlimited,
    /// Exactly these apps. An empty list means no app at all.
    Only(Vec<Uuid>),
}

impl AppScope {
    /// From the nullable `users.app_limit` column.
    pub fn from_column(ids: Option<Vec<Uuid>>) -> Self {
        ids.map_or(Self::Unlimited, Self::Only)
    }

    pub fn allows(&self, app: Uuid) -> bool {
        match self {
            Self::Unlimited => true,
            Self::Only(ids) => ids.contains(&app),
        }
    }

    pub fn is_limited(&self) -> bool {
        matches!(self, Self::Only(_))
    }

    /// The allowed ids for a SQL filter, `None` when there is no limit.
    pub fn ids(&self) -> Option<&[Uuid]> {
        match self {
            Self::Unlimited => None,
            Self::Only(ids) => Some(ids),
        }
    }
}

/// What to do with a request of a limited user.
#[derive(Debug, PartialEq, Eq)]
pub enum PathVerdict {
    Allow,
    Redirect(&'static str),
    /// An app the user may not reach: answered as if it did not exist.
    NotFound,
    Forbidden,
}

/// Pages a limited user may open as they are: the pages themselves filter by the limit, or
/// they hold nothing about apps (sign-out, second factor, own tokens and sessions).
const OPEN_EXACT: &[&str] = &[
    "/favicon.svg",
    "/sidebar.js",
    "/search",
    "/search.json",
    "/search.js",
    "/logout",
    "/reset-password",
    "/apps",
    "/apps/logs.js",
    "/monitoring/usage",
    "/logs/search",
];

const OPEN_TREES: &[&str] = &[
    "/2fa",
    "/settings/tokens",
    "/settings/sessions",
    "/settings/password",
    "/settings/2fa",
    "/settings/language",
    "/invite",
    "/login",
    "/setup",
    "/demo",
];

fn under(path: &str, base: &str) -> bool {
    path.strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The decision for one request path. An unlimited user always passes.
pub fn check_path(scope: &AppScope, path: &str) -> PathVerdict {
    if !scope.is_limited() {
        return PathVerdict::Allow;
    }
    if path == "/" {
        return PathVerdict::Redirect("/apps");
    }
    if OPEN_EXACT.contains(&path) || OPEN_TREES.iter().any(|t| under(path, t)) {
        return PathVerdict::Allow;
    }
    // `/apps/{id}` and everything below it: pages, actions, logs, the log socket, usage.
    if let Some(rest) = path.strip_prefix("/apps/") {
        let id = rest.split('/').next().unwrap_or("");
        return match Uuid::parse_str(id) {
            Ok(id) if scope.allows(id) => PathVerdict::Allow,
            Ok(_) => PathVerdict::NotFound,
            Err(_) => PathVerdict::Forbidden,
        };
    }
    PathVerdict::Forbidden
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    #[test]
    fn a_limited_user_can_still_set_a_forgotten_password() {
        let s = AppScope::from_column(Some(vec![id(1)]));
        assert_eq!(check_path(&s, "/reset-password"), PathVerdict::Allow);
    }

    #[test]
    fn no_limit_means_every_app_and_every_path() {
        let s = AppScope::from_column(None);
        assert!(s.allows(id(1)) && !s.is_limited() && s.ids().is_none());
        assert_eq!(check_path(&s, "/servers/x/remove"), PathVerdict::Allow);
    }

    #[test]
    fn a_list_allows_exactly_those_apps_and_an_empty_list_none() {
        let s = AppScope::from_column(Some(vec![id(1)]));
        assert!(s.allows(id(1)) && !s.allows(id(2)) && s.is_limited());
        let none = AppScope::Only(Vec::new());
        assert!(!none.allows(id(1)) && none.is_limited());
    }

    #[test]
    fn a_limited_user_reaches_only_the_chosen_app_below_apps() {
        let s = AppScope::Only(vec![id(1)]);
        let mine = id(1);
        let other = id(2);
        for tail in [
            "", "/logs", "/logs/ws", "/usage", "/deploy", "/secrets", "/move",
        ] {
            assert_eq!(
                check_path(&s, &format!("/apps/{mine}{tail}")),
                PathVerdict::Allow
            );
            assert_eq!(
                check_path(&s, &format!("/apps/{other}{tail}")),
                PathVerdict::NotFound,
                "{tail}"
            );
        }
        // The same id in the other spellings the id parser accepts.
        assert_eq!(
            check_path(&s, &format!("/apps/{}", other.simple())),
            PathVerdict::NotFound
        );
        assert_eq!(
            check_path(&s, &format!("/apps/{}", mine.simple())),
            PathVerdict::Allow
        );
    }

    #[test]
    fn everything_not_named_is_closed_to_a_limited_user() {
        let s = AppScope::Only(vec![id(1)]);
        for p in [
            "/servers",
            "/servers/9/containers",
            "/terminal",
            "/terminal/9/web/ws",
            "/terminal-sessions",
            "/backups",
            "/databases",
            "/monitoring",
            "/activity",
            "/alerts",
            "/users",
            "/registries",
            "/status",
            "/home",
            "/apps/new",
            "/apps/import",
            "/apps/templates",
            "/apps/not-an-id/logs",
            "/apps/%31/logs",
            "/apps//logs",
            "/settings/appearance",
            "/settings/tokensx",
            "/something/new",
        ] {
            assert_eq!(check_path(&s, p), PathVerdict::Forbidden, "{p}");
        }
    }

    #[test]
    fn the_home_page_sends_a_limited_user_to_the_app_list() {
        let s = AppScope::Only(Vec::new());
        assert_eq!(check_path(&s, "/"), PathVerdict::Redirect("/apps"));
        for p in [
            "/apps",
            "/search.json",
            "/logout",
            "/2fa/verify",
            "/settings/tokens/5/revoke",
            "/settings/password",
            "/settings/language",
        ] {
            assert_eq!(check_path(&s, p), PathVerdict::Allow, "{p}");
        }
    }
}
