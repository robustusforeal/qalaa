//! Opens the panel's private key, with the passphrase from a file when one is set. The
//! passphrase is read here, held only for the call, and never put into an error.

use qalaa_core::runtime::RuntimeError;
use russh::keys::ssh_key::{self, PrivateKey};
use russh::keys::{Error as KeyError, load_secret_key};

use crate::KeyFiles;

/// Start of the error when the key is stored with a passphrase and none is configured.
/// Callers match on it to show a specific message instead of "unreachable".
pub const KEY_NEEDS_PASSPHRASE: &str = "key_needs_passphrase";

/// Start of the error when a passphrase is configured and does not open the key.
pub const KEY_WRONG_PASSPHRASE: &str = "key_wrong_passphrase";

/// What went wrong with the key, without any key material or passphrase in the text.
fn key_error(e: &KeyError, had_passphrase: bool, encrypted_pem: bool) -> RuntimeError {
    let needs = || {
        format!(
            "{KEY_NEEDS_PASSPHRASE}: the private key is protected by a passphrase and \
             QALAA_SSH_KEY_PASSPHRASE_FILE is not set"
        )
    };
    let wrong = || {
        format!(
            "{KEY_WRONG_PASSPHRASE}: the passphrase in QALAA_SSH_KEY_PASSPHRASE_FILE does not \
             open the private key"
        )
    };
    let text = match e {
        KeyError::KeyIsEncrypted => needs(),
        // A wrong passphrase decrypts to noise, which the key format catches as a bad check value.
        KeyError::SshKey(ssh_key::Error::Crypto) if had_passphrase => wrong(),
        // An encrypted PKCS#8 or PKCS#5 file fails with a generic decoding error when the
        // passphrase is missing or wrong, so the file header tells the two cases apart.
        _ if encrypted_pem && had_passphrase => wrong(),
        _ if encrypted_pem => needs(),
        other => format!("private key: {other}"),
    };
    RuntimeError::Connection(text)
}

/// True when the file is a PEM key stored with a passphrase (PKCS#8 or PKCS#5).
fn is_encrypted_pem(path: &std::path::Path) -> bool {
    std::fs::read(path).is_ok_and(|b| {
        let has = |needle: &[u8]| b.windows(needle.len()).any(|w| w == needle);
        has(b"BEGIN ENCRYPTED PRIVATE KEY") || has(b"Proc-Type: 4,ENCRYPTED")
    })
}

pub(crate) fn load_private_key(keys: &KeyFiles) -> Result<PrivateKey, RuntimeError> {
    let passphrase = keys
        .passphrase_file
        .as_deref()
        .map(crate::read_trimmed)
        .transpose()?;
    load_secret_key(&keys.private_key, passphrase.as_deref()).map_err(|e| {
        key_error(
            &e,
            passphrase.is_some(),
            is_encrypted_pem(&keys.private_key),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::ssh_key::{Cipher, Kdf, LineEnding};
    use std::path::{Path, PathBuf};

    const PASSPHRASE: &str = "correct horse battery staple";

    /// A throwaway ed25519 key, stored with `passphrase` when one is given.
    fn write_key(dir: &Path, name: &str, passphrase: Option<&str>) -> PathBuf {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
        if let Some(p) = passphrase {
            let mut salt = [0u8; 16];
            getrandom::fill(&mut salt).unwrap();
            key = key
                .encrypt_with(
                    Cipher::Aes256Ctr,
                    Kdf::Bcrypt {
                        salt: salt.to_vec(),
                        rounds: 4,
                    },
                    0x0102_0304,
                    p,
                )
                .unwrap();
        }
        let path = dir.join(name);
        std::fs::write(&path, key.to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
        path
    }

    fn write_text(dir: &Path, name: &str, text: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn scratch() -> PathBuf {
        let d = std::env::temp_dir().join(format!("qalaa-keyload-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn keys(private_key: PathBuf, passphrase_file: Option<PathBuf>) -> KeyFiles {
        KeyFiles {
            private_key,
            passphrase_file,
        }
    }

    fn message(e: RuntimeError) -> String {
        match e {
            RuntimeError::Connection(m) => m,
            other => panic!("not a connection error: {other}"),
        }
    }

    #[test]
    fn a_key_with_a_passphrase_opens_with_the_passphrase_file() {
        let d = scratch();
        let key = write_key(&d, "k", Some(PASSPHRASE));
        // A trailing newline, as an editor leaves it, is not part of the passphrase.
        let pass = write_text(&d, "pass", &format!("{PASSPHRASE}\n"));
        assert!(load_private_key(&keys(key, Some(pass))).is_ok());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_key_with_a_passphrase_and_no_file_says_so() {
        let d = scratch();
        let key = write_key(&d, "k", Some(PASSPHRASE));
        let m = message(load_private_key(&keys(key, None)).unwrap_err());
        assert!(m.starts_with(KEY_NEEDS_PASSPHRASE), "{m}");
        assert!(m.contains("QALAA_SSH_KEY_PASSPHRASE_FILE"), "{m}");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_wrong_passphrase_gets_its_own_error_that_does_not_repeat_it() {
        let d = scratch();
        let key = write_key(&d, "k", Some(PASSPHRASE));
        let wrong = "not the passphrase at all";
        let pass = write_text(&d, "pass", wrong);
        let m = message(load_private_key(&keys(key, Some(pass))).unwrap_err());
        assert!(m.starts_with(KEY_WRONG_PASSPHRASE), "{m}");
        assert!(!m.contains(wrong) && !m.contains(PASSPHRASE), "{m}");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn an_encrypted_pkcs8_file_gets_the_same_two_messages() {
        let d = scratch();
        let key = write_text(
            &d,
            "k",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
        );
        let m = message(load_private_key(&keys(key.clone(), None)).unwrap_err());
        assert!(m.starts_with(KEY_NEEDS_PASSPHRASE), "{m}");
        let pass = write_text(&d, "pass", PASSPHRASE);
        let m = message(load_private_key(&keys(key, Some(pass))).unwrap_err());
        assert!(m.starts_with(KEY_WRONG_PASSPHRASE), "{m}");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_passphrase_file_does_no_harm_for_a_key_without_one() {
        let d = scratch();
        let key = write_key(&d, "k", None);
        let pass = write_text(&d, "pass", PASSPHRASE);
        assert!(load_private_key(&keys(key, Some(pass))).is_ok());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_missing_passphrase_file_is_an_error_without_its_path_or_content() {
        let d = scratch();
        let key = write_key(&d, "k", Some(PASSPHRASE));
        let m = message(load_private_key(&keys(key, Some(d.join("missing")))).unwrap_err());
        assert!(m.contains("passphrase file unreadable"), "{m}");
        assert!(!m.contains("missing"), "{m}");
        let _ = std::fs::remove_dir_all(d);
    }
}
