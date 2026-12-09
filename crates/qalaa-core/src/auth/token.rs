//! Random bearer tokens. Only the SHA-256 of a token is ever stored.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::AuthError;

pub fn random_bytes<const N: usize>() -> Result<[u8; N], AuthError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| AuthError::Random)?;
    Ok(b)
}

/// 32 random bytes (256 bits), URL-safe base64. Used for session ids, invite tokens,
/// setup tokens and CSRF tokens.
pub fn new_token() -> Result<String, AuthError> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes::<32>()?))
}

pub fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_long_and_unique() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_ne!(a, b);
        assert!(a.len() >= 43); // 32 bytes in base64
    }

    #[test]
    fn hash_is_stable_and_not_the_token() {
        let t = "abc";
        assert_eq!(hash_token(t), hash_token(t));
        assert_ne!(hash_token("abc"), hash_token("abd"));
    }

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq("same", "same"));
        assert!(!ct_eq("same", "diff"));
        assert!(!ct_eq("a", "ab"));
    }
}
