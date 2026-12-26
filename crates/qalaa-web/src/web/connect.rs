//! The one place a connection to a server is made, from the server record and the panel's
//! SSH settings.

use std::path::PathBuf;

use qalaa_core::store::ServerRecord;
use qalaa_ssh::{KeyFiles, SshDocker, SshTarget};

use crate::web::state::AppState;

impl AppState {
    /// The key file at `private_key`, with the passphrase file when one is configured.
    pub(super) fn key_files(&self, private_key: PathBuf) -> KeyFiles {
        KeyFiles {
            private_key,
            passphrase_file: self.cfg.ssh_key_passphrase_file.clone(),
        }
    }

    /// The pinned SSH connection for a stored server.
    pub(super) fn docker(&self, rec: &ServerRecord) -> SshDocker {
        SshDocker::new(
            SshTarget {
                host: rec.host.clone(),
                port: rec.port,
                user: rec.ssh_user.clone(),
                pinned_fingerprint: rec.host_key_fingerprint.clone(),
            },
            self.key_files(PathBuf::from(&rec.ssh_key_path)),
        )
    }
}
