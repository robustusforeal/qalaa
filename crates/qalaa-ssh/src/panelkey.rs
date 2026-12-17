//! The panel's own SSH key: one ed25519 key pair, created the first time it is needed.
//! The private half stays in a 0600 file and is never returned; only the public line is.
//!
//! Rotation keeps two files next to each other. The active key is the file the servers'
//! records point at. A new key is staged beside it as `<path>.next`; switching moves the
//! active file to `<path>.previous` and renames the staged file into place, so the old key
//! stays usable until the rename has happened.

use std::io::Write;
use std::path::{Path, PathBuf};

use russh::keys::load_secret_key;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{Cipher, Kdf, LineEnding, PrivateKey};

/// Where the panel keeps its key unless `QALAA_SSH_KEY_PATH` says otherwise.
pub const DEFAULT_PANEL_KEY: &str = "/var/lib/qalaa/ssh/target_ed25519";

/// Comment on the public line, so an operator can tell the entry apart on a server.
const COMMENT: &str = "qalaa-panel";

/// bcrypt rounds for a key that is stored with a passphrase (the OpenSSH default).
const KDF_ROUNDS: u32 = 16;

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

fn new_key() -> std::io::Result<PrivateKey> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(io_err)?;
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    key.set_comment(COMMENT);
    Ok(key)
}

/// The public line of the key in `path`. The public half of an OpenSSH key is readable
/// without its passphrase, so a key stored with one works here too.
fn public_line_of(path: &Path) -> std::io::Result<String> {
    let bytes = std::fs::read(path)?;
    match PrivateKey::from_openssh(&bytes) {
        Ok(mut key) => {
            // An encrypted key keeps its comment inside the encrypted part, so the public
            // line would lose it; every panel key carries the same comment.
            if key.is_encrypted() {
                key.set_comment(COMMENT);
            }
            public_line(&key)
        }
        Err(_) => public_line(&load_secret_key(path, None).map_err(io_err)?),
    }
}

/// Returns the public key at `path`, creating the key pair first if the file is missing.
/// The private file is created with mode 0600 and never overwritten.
pub fn ensure_panel_key(path: &Path) -> std::io::Result<PanelKey> {
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
    }
    let key = new_key()?;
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
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(PanelKey {
            public_line: public_line_of(path)?,
            generated: false,
        }),
        Err(e) => Err(e),
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

/// Where a new key waits until the Owner switches to it.
pub fn staged_path(active: &Path) -> PathBuf {
    with_suffix(active, "next")
}

/// Where the replaced key is kept after a switch.
pub fn previous_path(active: &Path) -> PathBuf {
    with_suffix(active, "previous")
}

/// The public line of the staged key, or `None` when none waits.
pub fn staged_public_line(active: &Path) -> std::io::Result<Option<String>> {
    match public_line_of(&staged_path(active)) {
        Ok(line) => Ok(Some(line)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Creates a new key next to the active one and returns its public line. Fails with
/// `AlreadyExists` when a staged key waits already, and with `NotFound` when there is no
/// active key to replace. When `passphrase_file` is set the new key is stored with that
/// passphrase, so rotating never weakens how the key sits on disk.
pub fn create_staged_key(active: &Path, passphrase_file: Option<&Path>) -> std::io::Result<String> {
    if !active.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "there is no active panel key",
        ));
    }
    let key = new_key()?;
    let line = public_line(&key)?;
    let stored = match passphrase_file {
        Some(p) => {
            let passphrase = crate::read_trimmed(p).map_err(io_err)?;
            encrypt(&key, &passphrase)?
        }
        None => key,
    };
    let pem = stored.to_openssh(LineEnding::LF).map_err(io_err)?;
    create_new_atomic(&staged_path(active), pem.as_bytes())?;
    Ok(line)
}

fn encrypt(key: &PrivateKey, passphrase: &str) -> std::io::Result<PrivateKey> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(io_err)?;
    let mut check = [0u8; 4];
    getrandom::fill(&mut check).map_err(io_err)?;
    key.encrypt_with(
        Cipher::Aes256Ctr,
        Kdf::Bcrypt {
            salt: salt.to_vec(),
            rounds: KDF_ROUNDS,
        },
        u32::from_le_bytes(check),
        passphrase,
    )
    .map_err(io_err)
}

/// Removes the staged key. `false` when there was none.
pub fn discard_staged_key(active: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(staged_path(active)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Makes the staged key the active one and returns its public line. The old key is copied to
/// `<path>.previous` first, and the staged file replaces the active one with one rename. Any
/// failure before that rename leaves the active key as it was.
pub fn switch_to_staged_key(active: &Path) -> std::io::Result<String> {
    let staged = staged_path(active);
    // The staged file must exist and parse before anything moves.
    let line = public_line_of(&staged)?;
    let old = std::fs::read(active)?;
    replace_atomic(&previous_path(active), &old)?;
    std::fs::rename(&staged, active)?;
    Ok(line)
}

/// A sibling file name for a write that is finished by a rename or a link.
fn tmp_sibling(path: &Path) -> std::io::Result<PathBuf> {
    let mut random = [0u8; 8];
    getrandom::fill(&mut random).map_err(io_err)?;
    Ok(with_suffix(
        path,
        &format!("{:016x}.tmp", u64::from_le_bytes(random)),
    ))
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = open_new_private(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Writes `bytes` to `path` only if `path` does not exist yet: the content is complete
/// before the name appears, and two callers cannot both win.
fn create_new_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = tmp_sibling(path)?;
    let done = write_private(&tmp, bytes).and_then(|()| std::fs::hard_link(&tmp, path));
    let _ = std::fs::remove_file(&tmp);
    done
}

/// Writes `bytes` to `path`, replacing what is there, with no moment where the file is half
/// written.
fn replace_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = tmp_sibling(path)?;
    let done = write_private(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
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

    fn cleanup(p: &Path) {
        let _ = std::fs::remove_dir_all(p.parent().unwrap().parent().unwrap());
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
        cleanup(&p);
    }

    #[cfg(unix)]
    #[test]
    fn private_file_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let p = temp_key_path();
        ensure_panel_key(&p).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        cleanup(&p);
    }

    #[test]
    fn a_staged_key_waits_next_to_the_active_one_and_changes_nothing() {
        let p = temp_key_path();
        let active = ensure_panel_key(&p).unwrap();
        assert_eq!(staged_public_line(&p).unwrap(), None);
        let staged = create_staged_key(&p, None).unwrap();
        assert_ne!(staged, active.public_line);
        assert!(staged.starts_with("ssh-ed25519 ") && staged.ends_with(COMMENT));
        assert_eq!(staged_public_line(&p).unwrap(), Some(staged));
        // The active key is untouched and still the one in use.
        assert_eq!(
            ensure_panel_key(&p).unwrap().public_line,
            active.public_line
        );
        cleanup(&p);
    }

    #[cfg(unix)]
    #[test]
    fn the_staged_file_is_mode_0600_and_leaves_no_temp_file() {
        use std::os::unix::fs::PermissionsExt;
        let p = temp_key_path();
        ensure_panel_key(&p).unwrap();
        create_staged_key(&p, None).unwrap();
        let mode = std::fs::metadata(staged_path(&p))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let names: Vec<_> = std::fs::read_dir(p.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        cleanup(&p);
    }

    #[test]
    fn a_second_staged_key_is_refused_and_the_first_stays() {
        let p = temp_key_path();
        ensure_panel_key(&p).unwrap();
        let first = create_staged_key(&p, None).unwrap();
        let again = create_staged_key(&p, None).unwrap_err();
        assert_eq!(again.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(staged_public_line(&p).unwrap(), Some(first));
        cleanup(&p);
    }

    #[test]
    fn nothing_is_staged_without_an_active_key() {
        let p = temp_key_path();
        let e = create_staged_key(&p, None).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert!(!staged_path(&p).exists());
    }

    #[test]
    fn switching_installs_the_new_key_and_keeps_the_old_one_aside() {
        let p = temp_key_path();
        let old = ensure_panel_key(&p).unwrap().public_line;
        let new = create_staged_key(&p, None).unwrap();
        assert_eq!(switch_to_staged_key(&p).unwrap(), new);
        assert_eq!(ensure_panel_key(&p).unwrap().public_line, new);
        assert_eq!(public_line_of(&previous_path(&p)).unwrap(), old);
        assert!(!staged_path(&p).exists());
        cleanup(&p);
    }

    #[test]
    fn switching_without_a_staged_key_leaves_the_active_key_alone() {
        let p = temp_key_path();
        let old = ensure_panel_key(&p).unwrap().public_line;
        let e = switch_to_staged_key(&p).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(ensure_panel_key(&p).unwrap().public_line, old);
        assert!(!previous_path(&p).exists());
        cleanup(&p);
    }

    #[test]
    fn a_damaged_staged_file_is_not_switched_to() {
        let p = temp_key_path();
        let old = ensure_panel_key(&p).unwrap().public_line;
        std::fs::write(staged_path(&p), b"not a key").unwrap();
        assert!(switch_to_staged_key(&p).is_err());
        assert_eq!(ensure_panel_key(&p).unwrap().public_line, old);
        cleanup(&p);
    }

    #[test]
    fn discarding_removes_only_the_staged_key() {
        let p = temp_key_path();
        let old = ensure_panel_key(&p).unwrap().public_line;
        assert!(!discard_staged_key(&p).unwrap());
        create_staged_key(&p, None).unwrap();
        assert!(discard_staged_key(&p).unwrap());
        assert_eq!(staged_public_line(&p).unwrap(), None);
        assert_eq!(ensure_panel_key(&p).unwrap().public_line, old);
        cleanup(&p);
    }

    #[test]
    fn with_a_passphrase_file_the_staged_key_is_stored_encrypted() {
        let p = temp_key_path();
        ensure_panel_key(&p).unwrap();
        let pass_file = p.parent().unwrap().join("pass");
        std::fs::write(&pass_file, "correct horse\n").unwrap();
        let line = create_staged_key(&p, Some(&pass_file)).unwrap();
        let pem = std::fs::read(staged_path(&p)).unwrap();
        let stored = PrivateKey::from_openssh(&pem).unwrap();
        assert!(stored.is_encrypted());
        // The public line is readable without the passphrase and matches.
        assert_eq!(staged_public_line(&p).unwrap(), Some(line));
        // It opens with the passphrase and not without.
        assert!(load_secret_key(staged_path(&p), Some("correct horse")).is_ok());
        assert!(load_secret_key(staged_path(&p), None).is_err());
        cleanup(&p);
    }
}
