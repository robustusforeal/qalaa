//! What the home page shows: counts, the kinds of item that need a look, and the setup steps.
//! Pure functions over a plain summary, so the rules are tested without a database.
//! The items themselves (one per failing thing) are built in `home_cards`.

pub mod cards;
pub mod servers;
#[cfg(feature = "db")]
pub mod store;

/// Counts the setup guide and the sidebar need. Gathered by the web layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HomeSummary {
    pub servers: usize,
    pub apps: usize,
    pub backup_targets: usize,
    pub users: usize,
}

/// One kind of thing that needs a look. The text of each lives in the locale files.
/// The order of the variants is the order they are shown in: the worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Attention {
    ServerDown,
    BackupFailed,
    DeployFailed,
    MonitorFailing,
    CertExpiring,
    BackupStale,
    NoServers,
    NoApps,
    NoBackupTargets,
}

impl Attention {
    pub fn key(self) -> &'static str {
        match self {
            Attention::ServerDown => "home.attn.server_down",
            Attention::BackupFailed => "home.attn.backup_failed",
            Attention::DeployFailed => "home.attn.deploy_failed",
            Attention::MonitorFailing => "home.attn.monitor_failing",
            Attention::CertExpiring => "home.attn.cert_expiring",
            Attention::BackupStale => "home.attn.backup_stale",
            Attention::NoServers => "home.attn.no_servers",
            Attention::NoApps => "home.attn.no_apps",
            Attention::NoBackupTargets => "home.attn.no_backups",
        }
    }

    /// Stable name used in the item key stored with a dismissal.
    pub fn code(self) -> &'static str {
        match self {
            Attention::ServerDown => "server_down",
            Attention::BackupFailed => "backup_failed",
            Attention::DeployFailed => "deploy_failed",
            Attention::MonitorFailing => "monitor_failing",
            Attention::CertExpiring => "cert_expiring",
            Attention::BackupStale => "backup_stale",
            Attention::NoServers => "no_servers",
            Attention::NoApps => "no_apps",
            Attention::NoBackupTargets => "no_backups",
        }
    }

    /// Where the fix is. A failed deployment is fixed on its app's page: see `Problem::href`.
    pub fn href(self) -> &'static str {
        match self {
            Attention::ServerDown => "/",
            Attention::BackupFailed | Attention::BackupStale | Attention::NoBackupTargets => {
                "/backups"
            }
            Attention::MonitorFailing | Attention::CertExpiring => "/monitoring",
            Attention::DeployFailed => "/",
            Attention::NoServers => "/servers/new",
            Attention::NoApps => "/apps/new",
        }
    }
}

/// The setup gaps, in the order the owner should close them. Empty means setup is done.
pub fn attention(s: &HomeSummary) -> Vec<Attention> {
    let mut out = Vec::new();
    if s.servers == 0 {
        out.push(Attention::NoServers);
    } else if s.apps == 0 {
        out.push(Attention::NoApps);
    }
    if s.apps > 0 && s.backup_targets == 0 {
        out.push(Attention::NoBackupTargets);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupStep {
    pub key: &'static str,
    pub href: &'static str,
    pub done: bool,
}

/// The setup guide: five steps, in any order, each done when its data exists.
pub fn setup_steps(s: &HomeSummary) -> Vec<SetupStep> {
    vec![
        SetupStep {
            key: "home.step.server",
            href: "/servers/new",
            done: s.servers > 0,
        },
        SetupStep {
            key: "home.step.app",
            href: "/apps/new",
            done: s.apps > 0,
        },
        SetupStep {
            key: "home.step.backup",
            href: "/backups",
            done: s.backup_targets > 0,
        },
        SetupStep {
            key: "home.step.team",
            href: "/users",
            done: s.users > 1,
        },
    ]
}

/// How many setup steps are still open. The sidebar shows this next to the guide link.
pub fn steps_left(s: &HomeSummary) -> usize {
    setup_steps(s).iter().filter(|x| !x.done).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const ALL: [Attention; 9] = [
        Attention::ServerDown,
        Attention::BackupFailed,
        Attention::DeployFailed,
        Attention::MonitorFailing,
        Attention::CertExpiring,
        Attention::BackupStale,
        Attention::NoServers,
        Attention::NoApps,
        Attention::NoBackupTargets,
    ];

    fn s(servers: usize, apps: usize, backup_targets: usize, users: usize) -> HomeSummary {
        HomeSummary {
            servers,
            apps,
            backup_targets,
            users,
        }
    }

    #[test]
    fn a_new_panel_asks_for_a_server_first_and_only_that() {
        assert_eq!(attention(&s(0, 0, 0, 1)), vec![Attention::NoServers]);
    }

    #[test]
    fn a_server_without_apps_asks_for_an_app() {
        assert_eq!(attention(&s(1, 0, 0, 1)), vec![Attention::NoApps]);
    }

    #[test]
    fn apps_without_a_backup_target_ask_for_one() {
        assert_eq!(attention(&s(1, 2, 0, 1)), vec![Attention::NoBackupTargets]);
    }

    #[test]
    fn a_complete_setup_needs_no_look() {
        assert!(attention(&s(2, 3, 1, 2)).is_empty());
    }

    #[test]
    fn setup_steps_follow_the_data() {
        let done: Vec<bool> = setup_steps(&s(1, 0, 1, 1)).iter().map(|x| x.done).collect();
        assert_eq!(done, vec![true, false, true, false]);
        assert!(setup_steps(&s(1, 1, 1, 2)).iter().all(|x| x.done));
    }

    #[test]
    fn steps_left_counts_the_open_steps() {
        assert_eq!(steps_left(&s(0, 0, 0, 1)), 4);
        assert_eq!(steps_left(&s(1, 0, 1, 1)), 2);
        assert_eq!(steps_left(&s(1, 1, 1, 2)), 0);
    }

    #[test]
    fn the_keys_exist_in_both_locales() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let ar = parse(AR_JSON).expect("ar.json parses");
        let en = parse(EN_JSON).expect("en.json parses");
        for a in ALL {
            assert!(en.contains_key(a.key()), "en.json has {}", a.key());
            assert!(ar.contains_key(a.key()), "ar.json has {}", a.key());
        }
    }

    #[test]
    fn every_item_has_a_key_and_a_link() {
        for a in ALL {
            assert!(a.key().starts_with("home.attn."));
            assert!(a.href().starts_with('/'));
        }
    }

    #[test]
    fn the_worst_kinds_sort_first() {
        assert!(Attention::ServerDown < Attention::BackupStale);
        assert!(Attention::BackupStale < Attention::NoServers);
    }
}
