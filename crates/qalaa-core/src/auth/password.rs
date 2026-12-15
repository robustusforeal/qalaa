//! Argon2id password hashing (library defaults: Argon2id v19, per-hash random salt).

use std::sync::OnceLock;

use crate::passhash;

use super::AuthError;

pub const MIN_LEN: usize = 12;
pub use passhash::MAX_LEN;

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
    passhash::hash(password).ok_or(AuthError::Hash)
}

pub fn verify(password: &str, phc: &str) -> bool {
    passhash::verify(password, phc)
}

/// Burns the same time as a real verification, for logins naming an unknown user.
pub fn verify_dummy(password: &str) {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let phc = DUMMY.get_or_init(|| {
        super::token::new_token()
            .and_then(|p| hash(&p))
            .unwrap_or_default()
    });
    let _ = verify(password, phc);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_argon2id_and_verifies() {
        let pw = super::super::token::new_token().unwrap();
        let wrong = super::super::token::new_token().unwrap();
        let h = hash(&pw).unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify(&pw, &h));
        assert!(!verify(&wrong, &h));
    }

    #[test]
    fn short_password_is_refused() {
        assert!(hash(&super::super::token::new_token().unwrap()[..5]).is_err());
    }

    #[test]
    fn garbage_hash_never_verifies() {
        assert!(!verify(
            &super::super::token::new_token().unwrap(),
            "not-a-phc-string"
        ));
    }
}
