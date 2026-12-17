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
    /// Keys of earlier rotations (`QALAA_SECRET_KEY_OLD`). They only open, never seal.
    retired: Vec<Aes256Gcm>,
}

impl SecretBox {
    pub fn from_key_bytes(key: &[u8]) -> Result<Self, AuthError> {
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| AuthError::Crypto)?;
        Ok(Self {
            cipher,
            retired: Vec::new(),
        })
    }

    /// Adds the keys of earlier rotations: base64 keys separated by commas or white space.
    /// `open` tries them after the current key, so a backup sealed before a rotation still
    /// reads. A malformed entry is an error: a typo must stop the start, not lose a backup.
    pub fn with_retired(mut self, list: &Secret) -> Result<Self, AuthError> {
        for part in list
            .expose()
            .split([',', ' ', '\t', '\r', '\n'])
            .filter(|p| !p.is_empty())
        {
            let raw = STANDARD.decode(part).map_err(|_| AuthError::Crypto)?;
            self.retired
                .push(Aes256Gcm::new_from_slice(&raw).map_err(|_| AuthError::Crypto)?);
        }
        Ok(self)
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

    /// Opens with the current key, then with each retired key in the order they were listed.
    pub fn open(&self, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, AuthError> {
        if sealed.len() <= NONCE_LEN {
            return Err(AuthError::Crypto);
        }
        let (n, ct) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_from(n).map_err(|_| AuthError::Crypto)?;
        std::iter::once(&self.cipher)
            .chain(&self.retired)
            .find_map(|c| c.decrypt(&nonce, Payload { msg: ct, aad }).ok())
            .ok_or(AuthError::Crypto)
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

    fn fresh() -> [u8; 32] {
        super::super::token::random_bytes::<32>().unwrap()
    }

    #[test]
    fn a_retired_key_opens_but_never_seals() {
        let (k_old, k_new) = (fresh(), fresh());
        let old = SecretBox::from_key_bytes(&k_old).unwrap();
        let sealed_old = old.seal(b"before", b"a").unwrap();
        let new = SecretBox::from_key_bytes(&k_new).unwrap();
        assert!(new.open(&sealed_old, b"a").is_err());

        let new = new
            .with_retired(&Secret::new(STANDARD.encode(k_old)))
            .unwrap();
        assert_eq!(new.open(&sealed_old, b"a").unwrap(), b"before");
        // What the new box seals needs the new key: the old box cannot open it.
        let sealed_new = new.seal(b"after", b"a").unwrap();
        assert!(old.open(&sealed_new, b"a").is_err());
        assert_eq!(new.open(&sealed_new, b"a").unwrap(), b"after");
    }

    #[test]
    fn the_retired_list_takes_several_keys_and_refuses_a_bad_one() {
        let (k1, k2, k3, current) = (fresh(), fresh(), fresh(), fresh());
        let list = Secret::new(format!(
            "{}, {}\n{}",
            STANDARD.encode(k1),
            STANDARD.encode(k2),
            STANDARD.encode(k3)
        ));
        let boxed = SecretBox::from_key_bytes(&current)
            .unwrap()
            .with_retired(&list)
            .unwrap();
        let from_third = SecretBox::from_key_bytes(&k3)
            .unwrap()
            .seal(b"x", b"")
            .unwrap();
        assert_eq!(boxed.open(&from_third, b"").unwrap(), b"x");
        let short = STANDARD.encode(super::super::token::random_bytes::<16>().unwrap());
        for bad in ["not base64!", short.as_str()] {
            let r = SecretBox::from_key_bytes(&current)
                .unwrap()
                .with_retired(&Secret::new(bad));
            assert!(r.is_err(), "{bad}");
        }
    }
    #[test]
    fn bad_key_length_is_refused() {
        assert!(
            SecretBox::from_key_bytes(&super::super::token::random_bytes::<16>().unwrap()).is_err()
        );
    }
}
