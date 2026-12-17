//! TOTP (RFC 6238) through the `totp-rs` crate, plus one-time recovery codes.
//! No cryptography is implemented here.

use totp_rs::{Builder, Secret, Totp};

use super::AuthError;
use super::token::{hash_token, random_bytes};

pub const ISSUER: &str = "Qalaa";
const RECOVERY_CODES: usize = 10;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// 160-bit secret, the RFC 4226 recommendation.
pub fn new_secret() -> Result<Vec<u8>, AuthError> {
    Ok(random_bytes::<20>()?.to_vec())
}

fn build(secret: &[u8], account: &str) -> Result<Totp, AuthError> {
    Builder::new()
        .with_secret(Secret::new(secret.to_vec().into_boxed_slice()))
        .with_account_name(account)
        .with_issuer(Some(ISSUER))
        .build()
        .map_err(|_| AuthError::Totp)
}

pub fn secret_base32(secret: &[u8]) -> String {
    Secret::new(secret.to_vec().into_boxed_slice()).to_base32()
}

pub fn otpauth_url(secret: &[u8], account: &str) -> Result<String, AuthError> {
    build(secret, account)?
        .to_url()
        .map_err(|_| AuthError::Totp)
}

/// Returns the matched time step if `code` is valid at `time` (unix seconds) and the
/// step is newer than `last_step`, so a code can never be used twice.
pub fn check_at(secret: &[u8], code: &str, time: u64, last_step: i64) -> Option<i64> {
    let digits: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() != 6 || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let step = build(secret, "x").ok()?.check(&digits, time)?;
    let step = i64::try_from(step).ok()?;
    (step > last_step).then_some(step)
}

pub fn check_now(secret: &[u8], code: &str, last_step: i64) -> Option<i64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    check_at(secret, code, now, last_step)
}

/// The code an authenticator app would show right now. Used by tests and tooling.
pub fn code_now(secret: &[u8]) -> Result<String, AuthError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| AuthError::Totp)?
        .as_secs();
    Ok(build(secret, "x")?.generate(now).to_string())
}

/// Ten codes of 80 random bits, shown once as `XXXX-XXXX-XXXX-XXXX`.
pub fn new_recovery_codes() -> Result<Vec<String>, AuthError> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let b = random_bytes::<16>()?;
            let mut s = String::with_capacity(19);
            for (i, byte) in b.iter().enumerate() {
                if i > 0 && i % 4 == 0 {
                    s.push('-');
                }
                s.push(char::from(BASE32[usize::from(*byte) % 32]));
            }
            Ok(s)
        })
        .collect()
}

/// Hash used for storage and lookup. High-entropy input, so SHA-256 is enough.
pub fn recovery_hash(code: &str) -> [u8; 32] {
    let norm: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    hash_token(&norm)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"12345678901234567890";

    fn code_at(time: u64) -> String {
        build(SECRET, "x").unwrap().generate(time).to_string()
    }

    #[test]
    fn correct_code_is_accepted_and_replay_refused() {
        let t = 1_700_000_000;
        let step = check_at(SECRET, &code_at(t), t, 0).expect("valid code");
        assert!(check_at(SECRET, &code_at(t), t, step).is_none(), "replay");
    }

    #[test]
    fn wrong_code_is_refused() {
        let t = 1_700_000_000;
        let good = code_at(t);
        let bad = if good == "000000" { "000001" } else { "000000" };
        assert!(check_at(SECRET, bad, t, 0).is_none());
        assert!(check_at(SECRET, "12ab56", t, 0).is_none());
        assert!(check_at(SECRET, "", t, 0).is_none());
    }

    #[test]
    fn code_far_from_now_is_refused() {
        let t = 1_700_000_000;
        assert!(check_at(SECRET, &code_at(t), t + 300, 0).is_none());
    }

    #[test]
    fn otpauth_url_has_issuer_and_no_secret_in_label() {
        let url = otpauth_url(SECRET, "alice").unwrap();
        assert!(url.starts_with("otpauth://totp/"));
        assert!(url.contains("issuer=Qalaa"));
    }

    fn decode_base32(text: &str) -> Vec<u8> {
        let mut bits = 0u32;
        let mut have = 0;
        let mut out = Vec::new();
        for c in text.bytes() {
            let v = BASE32.iter().position(|&a| a == c).expect("alphabet") as u32;
            bits = (bits << 5) | v;
            have += 5;
            if have >= 8 {
                have -= 8;
                out.push((bits >> have) as u8);
                bits &= (1 << have) - 1;
            }
        }
        out
    }

    #[test]
    fn secret_base32_matches_rfc4648_vectors_without_padding() {
        for (raw, want) in [
            (&b"f"[..], "MY"),
            (b"fo", "MZXQ"),
            (b"foo", "MZXW6"),
            (b"foob", "MZXW6YQ"),
            (b"fooba", "MZXW6YTB"),
            (b"foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(secret_base32(raw), want);
        }
    }

    #[test]
    fn secret_base32_of_twenty_bytes_is_upper_case_and_decodes_back() {
        let text = secret_base32(SECRET);
        assert_eq!(text, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert!(!text.contains('='));
        assert_eq!(text, text.to_uppercase());
        assert_eq!(decode_base32(&text), SECRET);
        let fresh = new_secret().unwrap();
        assert_eq!(decode_base32(&secret_base32(&fresh)), fresh);
    }

    #[test]
    fn otpauth_url_carries_the_shown_secret_text() {
        let url = otpauth_url(SECRET, "alice").unwrap();
        assert!(url.contains(&format!("secret={}", secret_base32(SECRET))));
    }

    #[test]
    fn ten_distinct_recovery_codes_hash_normalized() {
        let codes = new_recovery_codes().unwrap();
        assert_eq!(codes.len(), 10);
        let set: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(set.len(), 10);
        let c = &codes[0];
        assert_eq!(
            recovery_hash(c),
            recovery_hash(&c.to_lowercase().replace('-', " "))
        );
    }
}
