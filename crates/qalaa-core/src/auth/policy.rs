//! One place that decides what each role may do. Every handler calls `require`.

use crate::role::Role;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    ViewServers,
    ManageServers,
    ManageUsers,
    ViewApps,
    /// Create apps and deploy them.
    ManageApps,
    /// Send the test alert mail. Owner only.
    ManageAlerts,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("forbidden")]
pub struct Forbidden;

/// Deny by default: a new `Action` is allowed for nobody until listed here.
pub fn allowed(role: Role, action: Action) -> bool {
    match action {
        Action::ViewServers => matches!(role, Role::Owner | Role::Admin | Role::Viewer),
        Action::ManageServers => matches!(role, Role::Owner | Role::Admin),
        Action::ManageUsers => matches!(role, Role::Owner),
        Action::ViewApps => matches!(role, Role::Owner | Role::Admin | Role::Viewer),
        Action::ManageApps => matches!(role, Role::Owner | Role::Admin),
        Action::ManageAlerts => matches!(role, Role::Owner),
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
    fn only_owner_manages_users() {
        assert!(require(Role::Owner, Action::ManageUsers).is_ok());
        assert_eq!(require(Role::Admin, Action::ManageUsers), Err(Forbidden));
        assert!(require(Role::Admin, Action::ManageServers).is_ok());
    }
}
