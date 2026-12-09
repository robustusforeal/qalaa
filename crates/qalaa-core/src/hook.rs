//! Webhook signatures in the GitHub `X-Hub-Signature-256` format: `sha256=` followed by
//! the lowercase hex HMAC-SHA256 of the raw request body, keyed with the shared secret.
//! The comparison takes the same time wherever the two values differ.

use sha2::{Digest, Sha256};

use crate::auth::token::ct_eq;

const BLOCK: usize = 64;

/// HMAC-SHA256 (RFC 2104). Written out because it is twelve lines and avoids one more
/// dependency on the path that guards the build queue.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        k[..32].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let inner_hash: [u8; 32] = inner.finalize().into();
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The header value a sender with `secret` produces for `body`.
pub fn signature_header(secret: &[u8], body: &[u8]) -> String {
    format!("sha256={}", hex(&hmac_sha256(secret, body)))
}

/// True only for a header that matches the body. A missing header, another algorithm
/// prefix, bad hex or a different body all give false.
pub fn signature_ok(secret: &[u8], body: &[u8], header: Option<&str>) -> bool {
    let Some(given) = header else {
        return false;
    };
    ct_eq(
        &signature_header(secret, body),
        &given.trim().to_ascii_lowercase(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231 test case 2.
    #[test]
    fn hmac_matches_the_published_vectors() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than the block size.
        let long = [0xaau8; 131];
        assert_eq!(
            hex(&hmac_sha256(
                &long,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn a_valid_signature_passes() {
        let (secret, body) = (
            b"a-long-enough-secret".as_slice(),
            br#"{"ref":"x"}"#.as_slice(),
        );
        let h = signature_header(secret, body);
        assert!(h.starts_with("sha256=") && h.len() == 7 + 64);
        assert!(signature_ok(secret, body, Some(&h)));
        assert!(signature_ok(
            secret,
            body,
            Some(&h.to_ascii_uppercase().replace("SHA256=", "sha256="))
        ));
    }

    #[test]
    fn tampered_missing_or_foreign_signatures_fail() {
        let (secret, body) = (b"a-long-enough-secret".as_slice(), b"payload".as_slice());
        let h = signature_header(secret, body);
        assert!(
            !signature_ok(secret, b"payload!", Some(&h)),
            "tampered body"
        );
        assert!(
            !signature_ok(b"other-secret-value!!", body, Some(&h)),
            "wrong secret"
        );
        assert!(!signature_ok(secret, body, None), "missing header");
        assert!(!signature_ok(secret, body, Some("")));
        assert!(!signature_ok(
            secret,
            body,
            Some(&h.replace("sha256=", "sha1="))
        ));
        assert!(!signature_ok(secret, body, Some(&h[7..])), "no prefix");
        assert!(!signature_ok(secret, body, Some("sha256=zz")));
        let mut flipped = h.clone();
        flipped.pop();
        flipped.push(if h.ends_with('0') { '1' } else { '0' });
        assert!(
            !signature_ok(secret, body, Some(&flipped)),
            "one nibble off"
        );
    }
}
