//! Server records. The host key fingerprint is mandatory: Qalaa never trusts a key
//! on first use, the operator pins it when adding the server.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// What the panel is allowed to show about a server. No keys, no secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerView {
    pub id: Uuid,
    pub name: String,
    pub host: String,
    pub port: u16,
}
