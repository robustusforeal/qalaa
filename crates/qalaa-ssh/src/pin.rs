//! Host key pinning. Pure logic, so the refuse-on-mismatch rule is unit tested.

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum HostKeyError {
    #[error("no host key is pinned for this server")]
    NotPinned,
    #[error("host key changed or unknown: expected {expected}, got {actual}")]
    Mismatch { expected: String, actual: String },
    #[error("host certificates are not supported")]
    Unsupported,
}

/// Accepts only an exact fingerprint match. An empty pin is refused, so a server
/// without a pinned key can never be reached by accident.
pub fn verify_pin(pinned: &str, actual: &str) -> Result<(), HostKeyError> {
    if pinned.is_empty() {
        return Err(HostKeyError::NotPinned);
    }
    if pinned == actual {
        Ok(())
    } else {
        Err(HostKeyError::Mismatch {
            expected: pinned.to_owned(),
            actual: actual.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, HashAlg, PrivateKey};

    fn fp(seed: u8) -> String {
        // Deterministic distinct keys are enough: derive from a fixed ed25519 seed.
        let key = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[seed; 32],
        ));
        assert_eq!(key.algorithm(), Algorithm::Ed25519);
        key.public_key().fingerprint(HashAlg::Sha256).to_string()
    }

    #[test]
    fn matching_fingerprint_is_accepted() {
        assert_eq!(verify_pin(&fp(1), &fp(1)), Ok(()));
    }

    #[test]
    fn changed_host_key_is_refused() {
        assert!(matches!(
            verify_pin(&fp(1), &fp(2)),
            Err(HostKeyError::Mismatch { .. })
        ));
    }

    #[test]
    fn unpinned_server_is_refused() {
        assert_eq!(verify_pin("", &fp(1)), Err(HostKeyError::NotPinned));
    }
}
