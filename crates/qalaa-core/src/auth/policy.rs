//! One place that decides what each role may do. Every handler calls `require`.

use crate::role::Role;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    ViewServers,
    ManageServers,
    /// Drop a lost server and everything on it from the panel. Owner only.
    ForgetServers,
    ManageUsers,
    ViewApps,
    /// Create apps and deploy them.
    ManageApps,
    /// Send the test alert mail. Owner only.
    ManageAlerts,
    /// See backups, drills and the audit export status.
    ViewBackups,
    /// Storage settings, targets, "back up now" and "restore drill now".
    ManageBackups,
    /// Download a decrypted backup. Owner only.
    DownloadBackups,
    /// Restore a backup into the live database. Owner only, re-authentication on top.
    RestoreBackups,
    /// Monitoring overview, alert rules and alert history.
    ViewMonitoring,
    /// Add, remove, enable and disable alert rules.
    ManageMonitoring,
    /// The container terminal and its recordings. Owner only. Recent re-authentication is
    /// checked on top of this (`terminal::guard`).
    OpenTerminal,
    /// App container logs, shown and followed live. Owner and Admin only: logs can hold
    /// secrets that the app printed, which a Viewer must not see.
    ViewLogs,
    /// Accent color, theme, density and panel name. Owner only.
    ManageAppearance,
    /// Create and revoke personal API tokens. Owner and Admin; an Admin only sees their own.
    ManageTokens,
    /// Approval and freeze rules of an app's deploys. Owner only: an Admin who could switch
    /// them off could approve their own deploys.
    ManageDeployPolicy,
    /// Sign-in with an OpenID Connect provider: provider, secret, domains, roles. Owner only.
    ManageOidc,
    /// The DNS provider token: it can change the records of every zone it covers. Owner only.
    ManageDns,
    /// The panel's own update check and update request. Owner only: it replaces the program
    /// that runs everything else.
    ManageUpdates,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("forbidden")]
pub struct Forbidden;

/// Deny by default: a new `Action` is allowed for nobody until listed here.
pub fn allowed(role: Role, action: Action) -> bool {
    match action {
        Action::ViewServers => matches!(role, Role::Owner | Role::Admin | Role::Viewer),
        Action::ManageServers => matches!(role, Role::Owner | Role::Admin),
        Action::ManageUsers | Action::ForgetServers => matches!(role, Role::Owner),
        Action::ViewApps => matches!(role, Role::Owner | Role::Admin | Role::Viewer),
        Action::ManageApps => matches!(role, Role::Owner | Role::Admin),
        Action::ManageAlerts => matches!(role, Role::Owner),
        Action::ViewBackups => matches!(role, Role::Owner | Role::Admin | Role::Viewer),
        Action::ManageBackups => matches!(role, Role::Owner | Role::Admin),
        Action::DownloadBackups | Action::RestoreBackups => matches!(role, Role::Owner),
        Action::ViewMonitoring => matches!(role, Role::Owner | Role::Admin | Role::Viewer),
        Action::ManageMonitoring => matches!(role, Role::Owner | Role::Admin),
        Action::OpenTerminal => role.may_open_container_terminal(),
        Action::ViewLogs => matches!(role, Role::Owner | Role::Admin),
        Action::ManageAppearance => matches!(role, Role::Owner),
        Action::ManageTokens => matches!(role, Role::Owner | Role::Admin),
        Action::ManageDeployPolicy
        | Action::ManageOidc
        | Action::ManageDns
        | Action::ManageUpdates => matches!(role, Role::Owner),
    }
}

pub fn require(role: Role, action: Action) -> Result<(), Forbidden> {
    if allowed(role, action) {
        Ok(())
    } else {
        Err(Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_owner_updates_the_panel() {
        assert!(require(Role::Owner, Action::ManageUpdates).is_ok());
        assert_eq!(require(Role::Admin, Action::ManageUpdates), Err(Forbidden));
        assert_eq!(require(Role::Viewer, Action::ManageUpdates), Err(Forbidden));
    }

    #[test]
    fn viewer_is_read_only() {
        assert!(require(Role::Viewer, Action::ViewServers).is_ok());
        assert_eq!(require(Role::Viewer, Action::ManageServers), Err(Forbidden));
        assert_eq!(require(Role::Viewer, Action::ManageUsers), Err(Forbidden));
        assert!(require(Role::Viewer, Action::ViewApps).is_ok());
        assert_eq!(require(Role::Viewer, Action::ManageApps), Err(Forbidden));
    }

    #[test]
    fn admin_deploys_but_a_viewer_never_does() {
        assert!(require(Role::Admin, Action::ManageApps).is_ok());
        assert!(require(Role::Owner, Action::ManageApps).is_ok());
    }

    #[test]
    fn only_owner_sends_the_test_alert() {
        assert!(require(Role::Owner, Action::ManageAlerts).is_ok());
        assert_eq!(require(Role::Admin, Action::ManageAlerts), Err(Forbidden));
        assert_eq!(require(Role::Viewer, Action::ManageAlerts), Err(Forbidden));
    }

    #[test]
    fn backups_are_read_only_for_viewers_and_downloads_are_owner_only() {
        assert!(require(Role::Viewer, Action::ViewBackups).is_ok());
        assert_eq!(require(Role::Viewer, Action::ManageBackups), Err(Forbidden));
        assert!(require(Role::Admin, Action::ManageBackups).is_ok());
        assert_eq!(
            require(Role::Admin, Action::DownloadBackups),
            Err(Forbidden)
        );
        assert_eq!(
            require(Role::Viewer, Action::DownloadBackups),
            Err(Forbidden)
        );
        assert!(require(Role::Owner, Action::DownloadBackups).is_ok());
        assert!(require(Role::Owner, Action::RestoreBackups).is_ok());
        assert_eq!(require(Role::Admin, Action::RestoreBackups), Err(Forbidden));
        assert_eq!(
            require(Role::Viewer, Action::RestoreBackups),
            Err(Forbidden)
        );
    }

    #[test]
    fn monitoring_is_read_only_for_viewers_and_the_terminal_is_owner_only() {
        assert!(require(Role::Viewer, Action::ViewMonitoring).is_ok());
        assert_eq!(
            require(Role::Viewer, Action::ManageMonitoring),
            Err(Forbidden)
        );
        assert!(require(Role::Admin, Action::ManageMonitoring).is_ok());
        assert!(require(Role::Owner, Action::ManageMonitoring).is_ok());
        assert!(require(Role::Owner, Action::OpenTerminal).is_ok());
        assert_eq!(require(Role::Admin, Action::OpenTerminal), Err(Forbidden));
        assert_eq!(require(Role::Viewer, Action::OpenTerminal), Err(Forbidden));
    }

    #[test]
    fn logs_are_for_owner_and_admin_only() {
        assert!(require(Role::Owner, Action::ViewLogs).is_ok());
        assert!(require(Role::Admin, Action::ViewLogs).is_ok());
        assert_eq!(require(Role::Viewer, Action::ViewLogs), Err(Forbidden));
    }

    #[test]
    fn only_owner_changes_the_appearance() {
        assert!(require(Role::Owner, Action::ManageAppearance).is_ok());
        assert_eq!(
            require(Role::Admin, Action::ManageAppearance),
            Err(Forbidden)
        );
        assert_eq!(
            require(Role::Viewer, Action::ManageAppearance),
            Err(Forbidden)
        );
    }

    #[test]
    fn token_roles_map_onto_the_same_policy_as_the_panel() {
        // What a token may do through /api/v1 is decided here, like for a session.
        assert!(require(Role::Viewer, Action::ViewApps).is_ok());
        assert_eq!(require(Role::Viewer, Action::ManageApps), Err(Forbidden));
        assert!(require(Role::Admin, Action::ManageApps).is_ok());
        assert!(require(Role::Owner, Action::ManageTokens).is_ok());
        assert!(require(Role::Admin, Action::ManageTokens).is_ok());
        assert_eq!(require(Role::Viewer, Action::ManageTokens), Err(Forbidden));
    }

    #[test]
    fn only_owner_changes_the_deploy_rules() {
        assert!(require(Role::Owner, Action::ManageDeployPolicy).is_ok());
        assert_eq!(
            require(Role::Admin, Action::ManageDeployPolicy),
            Err(Forbidden)
        );
        assert_eq!(
            require(Role::Viewer, Action::ManageDeployPolicy),
            Err(Forbidden)
        );
    }

    #[test]
    fn only_owner_manages_the_dns_token() {
        assert!(require(Role::Owner, Action::ManageDns).is_ok());
        assert_eq!(require(Role::Admin, Action::ManageDns), Err(Forbidden));
        assert_eq!(require(Role::Viewer, Action::ManageDns), Err(Forbidden));
    }

    #[test]
    fn only_owner_manages_users() {
        assert!(require(Role::Owner, Action::ManageUsers).is_ok());
        assert_eq!(require(Role::Admin, Action::ManageUsers), Err(Forbidden));
        assert!(require(Role::Admin, Action::ManageServers).is_ok());
    }
}
