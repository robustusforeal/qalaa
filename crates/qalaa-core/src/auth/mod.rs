//! Authentication building blocks. Pure logic lives here so it can be unit tested
//! without a database; persistence is in `crate::store`.

pub mod crypto;
pub mod password;
pub mod policy;
pub use crate::ratelimit;
pub mod scope;
pub mod token;
pub mod totp;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("random number generator failed")]
    Random,
    #[error("password hashing failed")]
    Hash,
    #[error("encryption failed")]
    Crypto,
    #[error("second factor error")]
    Totp,
    #[error("password must be between 12 and 256 characters")]
    PasswordLength,
    #[error("invalid username")]
    Username,
}

/// Usernames are lowercase `[a-z0-9._-]`, 3 to 64 chars. No `:` so they are safe
/// inside an otpauth label.
pub fn normalize_username(raw: &str) -> Result<String, AuthError> {
    let u = raw.trim().to_ascii_lowercase();
    let ok = (3..=64).contains(&u.len())
        && u.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if ok { Ok(u) } else { Err(AuthError::Username) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_rules() {
        assert_eq!(normalize_username(" Alice_1 ").unwrap(), "alice_1");
        assert!(normalize_username("ab").is_err());
        assert!(normalize_username("a:b-c").is_err());
        assert!(normalize_username("\u{0438}bc").is_err());
    }
}
