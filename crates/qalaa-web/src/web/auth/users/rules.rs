//! Decisions of the page that need no request, database or server.

use super::*;

pub(super) fn invitable(raw: &str) -> Option<Role> {
    Role::parse(raw).filter(|r| *r != Role::Owner)
}
