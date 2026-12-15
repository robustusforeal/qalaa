//! Argon2id hashing without the database stack, shared by the panel (`auth::password`)
//! and the proxy (basic auth). Library defaults: Argon2id v19, random salt per hash.

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};

/// Upper bound so a huge password cannot be used to burn CPU.
pub const MAX_LEN: usize = 256;

/// `None` only if the hasher itself fails.
pub fn hash(password: &str) -> Option<String> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .ok()
}

pub fn verify(password: &str, phc: &str) -> bool {
    if password.chars().count() > MAX_LEN {
        return false;
    }
    match PasswordHash::new(phc) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}
