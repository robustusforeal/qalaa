//! Encryption at rest for the TOTP secret: AES-256-GCM, random nonce per message,
//! the owning user id bound as associated data. The key comes from the environment or
//! a file (`QALAA_SECRET_KEY` / `QALAA_SECRET_KEY_FILE`, base64 of 32 bytes), never argv.

use aes_gcm::aead::{Aead, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use super::AuthError;
use crate::secret::Secret;

const NONCE_LEN: usize = 12;

pub struct SecretBox {
    cipher: Aes256Gcm,
}

impl SecretBox {
    pub fn from_key_bytes(key: &[u8]) -> Result<Self, AuthError> {
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| AuthError::Crypto)?;
        Ok(Self { cipher })
    }

    pub fn from_secret(key: &Secret) -> Result<Self, AuthError> {
        let raw = STANDARD
            .decode(key.expose().trim())
            .map_err(|_| AuthError::Crypto)?;
        Self::from_key_bytes(&raw)
    }

    /// Output is `nonce || ciphertext+tag`.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, AuthError> {
        let nonce = Nonce::generate();
        let ct = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AuthError::Crypto)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, AuthError> {
        if sealed.len() <= NONCE_LEN {
            return Err(AuthError::Crypto);
        }
        let (n, ct) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_from(n).map_err(|_| AuthError::Crypto)?;
        self.cipher
            .decrypt(&nonce, Payload { msg: ct, aad })
            .map_err(|_| AuthError::Crypto)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sb() -> SecretBox {
        static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
        let key = KEY.get_or_init(|| super::super::token::random_bytes::<32>().unwrap());
        SecretBox::from_key_bytes(key).unwrap()
    }

    #[test]
    fn roundtrip_and_ciphertext_hides_plaintext() {
        let sealed = sb().seal(b"JBSWY3DPEHPK3PXP", b"user-1").unwrap();
        assert!(!sealed.windows(8).any(|w| w == b"JBSWY3DP"));
        assert_eq!(sb().open(&sealed, b"user-1").unwrap(), b"JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn wrong_aad_or_tampering_is_refused() {
        let mut sealed = sb().seal(b"secret", b"user-1").unwrap();
        assert!(sb().open(&sealed, b"user-2").is_err());
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert!(sb().open(&sealed, b"user-1").is_err());
    }

    #[test]
    fn nonces_differ() {
        let a = sb().seal(b"x", b"").unwrap();
        let b = sb().seal(b"x", b"").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn bad_key_length_is_refused() {
        assert!(
            SecretBox::from_key_bytes(&super::super::token::random_bytes::<16>().unwrap()).is_err()
        );
    }
}
