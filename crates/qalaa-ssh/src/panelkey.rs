//! The panel's own SSH key: one ed25519 key pair, created the first time it is needed.
//! The private half stays in a 0600 file and is never returned; only the public line is.

use std::io::Write;
use std::path::Path;

use russh::keys::load_secret_key;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{LineEnding, PrivateKey};

/// Where the panel keeps its key unless `QALAA_SSH_KEY_PATH` says otherwise.
pub const DEFAULT_PANEL_KEY: &str = "/var/lib/qalaa/ssh/target_ed25519";

/// Comment on the public line, so an operator can tell the entry apart on a server.
const COMMENT: &str = "qalaa-panel";

/// The public key as one `authorized_keys` line, and whether this call created it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelKey {
    pub public_line: String,
    pub generated: bool,
}

fn io_err<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

fn public_line(key: &PrivateKey) -> std::io::Result<String> {
    key.public_key().to_openssh().map_err(io_err)
}

/// Returns the public key at `path`, creating the key pair first if the file is missing.
/// The private file is created with mode 0600 and never overwritten.
pub fn ensure_panel_key(path: &Path) -> std::io::Result<PanelKey> {
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(io_err)?;
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    key.set_comment(COMMENT);
    let pem = key.to_openssh(LineEnding::LF).map_err(io_err)?;
    match open_new_private(path) {
        Ok(mut f) => {
            f.write_all(pem.as_bytes())?;
            f.sync_all()?;
            Ok(PanelKey {
                public_line: public_line(&key)?,
                generated: true,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = load_secret_key(path, None).map_err(io_err)?;
            Ok(PanelKey {
                public_line: public_line(&existing)?,
                generated: false,
            })
        }
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn open_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_key_path() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("qalaa-key-{}", uuid::Uuid::new_v4()));
        d.join("ssh").join("target_ed25519")
    }

    #[test]
    fn key_is_created_once_and_reused() {
        let p = temp_key_path();
        let first = ensure_panel_key(&p).unwrap();
        assert!(first.generated);
        assert!(first.public_line.starts_with("ssh-ed25519 "));
        assert!(first.public_line.ends_with(COMMENT));
        let second = ensure_panel_key(&p).unwrap();
        assert!(!second.generated);
        assert_eq!(first.public_line, second.public_line);
        let _ = std::fs::remove_dir_all(p.parent().unwrap().parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn private_file_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let p = temp_key_path();
        ensure_panel_key(&p).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(p.parent().unwrap().parent().unwrap());
    }
}
