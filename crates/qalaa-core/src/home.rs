//! What the home page shows: counts, the items that need a look, and the setup steps.
//! Pure functions over a plain summary, so the rules are tested without a database.

/// Counts the page needs. Gathered by the web layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HomeSummary {
    pub servers: usize,
    pub apps: usize,
    pub backup_targets: usize,
    pub users: usize,
    /// Monitor rules that are firing right now.
    pub monitors_firing: usize,
    /// Backup targets whose last successful run is older than 48 hours, or that
    /// never ran.
    pub stale_backup_targets: usize,
}

/// One thing that needs a look. The text of each lives in the locale files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attention {
    NoServers,
    NoApps,
    NoBackupTargets,
    MonitorFiring,
    BackupStale,
}

impl Attention {
    pub fn key(self) -> &'static str {
        match self {
            Attention::NoServers => "home.attn.no_servers",
            Attention::NoApps => "home.attn.no_apps",
            Attention::NoBackupTargets => "home.attn.no_backups",
            Attention::MonitorFiring => "home.attn.monitor_firing",
            Attention::BackupStale => "home.attn.backup_stale",
        }
    }

    /// Where the fix is.
    pub fn href(self) -> &'static str {
        match self {
            Attention::NoServers => "/servers/new",
            Attention::NoApps => "/apps/new",
            Attention::NoBackupTargets => "/backups",
            Attention::MonitorFiring => "/monitors",
            Attention::BackupStale => "/backups",
        }
    }
}

/// Items in the order the owner should deal with them. Empty means nothing needs a look.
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
    // A firing monitor and a stale backup are problems on a set-up panel, so
    // they come after the setup gaps and are checked whether or not the panel
    // has apps.
    if s.monitors_firing > 0 {
        out.push(Attention::MonitorFiring);
    }
    if s.stale_backup_targets > 0 {
        out.push(Attention::BackupStale);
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

    fn s(servers: usize, apps: usize, backup_targets: usize, users: usize) -> HomeSummary {
        HomeSummary {
            servers,
            apps,
            backup_targets,
            users,
            ..HomeSummary::default()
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
    fn a_firing_monitor_needs_a_look() {
        let firing = HomeSummary {
            monitors_firing: 2,
            ..s(2, 3, 1, 2)
        };
        assert_eq!(attention(&firing), vec![Attention::MonitorFiring]);
    }

    #[test]
    fn a_backup_older_than_48_hours_needs_a_look() {
        let stale = HomeSummary {
            stale_backup_targets: 1,
            ..s(2, 3, 1, 2)
        };
        assert_eq!(attention(&stale), vec![Attention::BackupStale]);
    }

    #[test]
    fn setup_gaps_come_before_firing_rules() {
        let both = HomeSummary {
            monitors_firing: 1,
            stale_backup_targets: 1,
            ..s(1, 0, 0, 1)
        };
        assert_eq!(
            attention(&both),
            vec![
                Attention::NoApps,
                Attention::MonitorFiring,
                Attention::BackupStale
            ]
        );
    }

    #[test]
    fn the_new_keys_exist_in_both_locales() {
        use crate::i18n::{AR_JSON, EN_JSON, parse};
        let ar = parse(AR_JSON).expect("ar.json parses");
        let en = parse(EN_JSON).expect("en.json parses");
        for a in [Attention::MonitorFiring, Attention::BackupStale] {
            assert!(en.contains_key(a.key()), "en.json has {}", a.key());
            assert!(ar.contains_key(a.key()), "ar.json has {}", a.key());
        }
    }

    #[test]
    fn every_item_has_a_key_and_a_link() {
        for a in [
            Attention::NoServers,
            Attention::NoApps,
            Attention::NoBackupTargets,
            Attention::MonitorFiring,
            Attention::BackupStale,
        ] {
            assert!(a.key().starts_with("home.attn."));
            assert!(a.href().starts_with('/'));
        }
    }
}
