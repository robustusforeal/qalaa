//! Argon2id password hashing (library defaults: Argon2id v19, per-hash random salt).

use std::sync::OnceLock;

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};

use super::AuthError;

pub const MIN_LEN: usize = 12;
/// Upper bound so a huge password cannot be used to burn CPU.
pub const MAX_LEN: usize = 256;

pub fn check_policy(password: &str) -> Result<(), AuthError> {
    let n = password.chars().count();
    if (MIN_LEN..=MAX_LEN).contains(&n) {
        Ok(())
    } else {
        Err(AuthError::PasswordLength)
    }
}

pub fn hash(password: &str) -> Result<String, AuthError> {
    check_policy(password)?;
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|_| AuthError::Hash)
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

/// Burns the same time as a real verification, for logins naming an unknown user.
pub fn verify_dummy(password: &str) {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let phc = DUMMY.get_or_init(|| hash("dummy-password-for-timing").unwrap_or_default());
    let _ = verify(password, phc);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_argon2id_and_verifies() {
        let h = hash("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify("correct horse battery", &h));
        assert!(!verify("wrong horse battery!", &h));
    }

    #[test]
    fn short_password_is_refused() {
        assert!(hash("short").is_err());
    }

    #[test]
    fn garbage_hash_never_verifies() {
        assert!(!verify("whatever-long-password", "not-a-phc-string"));
    }
}
