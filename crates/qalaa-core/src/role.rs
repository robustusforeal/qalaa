//! Roles. Two-factor authentication is mandatory for every role (owner decision).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Admin,
    Viewer,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }

    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "owner" => Some(Role::Owner),
            "admin" => Some(Role::Admin),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }

    /// Every role needs a second factor. There is deliberately no exception.
    pub fn requires_2fa(self) -> bool {
        match self {
            Role::Owner | Role::Admin | Role::Viewer => true,
        }
    }

    /// The in-panel container terminal is for owners only; each session is audited.
    pub fn may_open_container_terminal(self) -> bool {
        matches!(self, Role::Owner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_roles_require_2fa() {
        for r in [Role::Owner, Role::Admin, Role::Viewer] {
            assert!(r.requires_2fa());
        }
    }

    #[test]
    fn terminal_is_owner_only() {
        assert!(Role::Owner.may_open_container_terminal());
        assert!(!Role::Admin.may_open_container_terminal());
        assert!(!Role::Viewer.may_open_container_terminal());
    }
}
