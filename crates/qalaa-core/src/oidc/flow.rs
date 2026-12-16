//! What the panel remembers between sending the visitor to the provider and receiving
//! them back: state, nonce, PKCE verifier and the redirect address. It travels in a short
//! lived cookie, sealed with the panel key, so the browser can neither read nor alter it.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::pkce::Pkce;
use crate::auth::AuthError;
use crate::auth::crypto::SecretBox;
use crate::auth::token::{ct_eq, new_token};

/// How long a visitor has at the provider's sign-in page.
pub const FLOW_TTL_SECS: i64 = 600;
const AAD: &[u8] = b"oidc.flow";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Flow {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub redirect_uri: String,
    /// Unix seconds.
    pub expires: i64,
}

impl Flow {
    /// Fresh random values. The challenge for the provider is derived from the verifier.
    pub fn new(redirect_uri: &str, now: i64) -> Result<(Self, String), AuthError> {
        let pkce = Pkce::new()?;
        let flow = Flow {
            state: new_token()?,
            nonce: new_token()?,
            verifier: pkce.verifier,
            redirect_uri: redirect_uri.to_owned(),
            expires: now + FLOW_TTL_SECS,
        };
        Ok((flow, pkce.challenge))
    }

    pub fn seal(&self, vault: &SecretBox) -> Option<String> {
        let json = serde_json::to_vec(self).ok()?;
        vault
            .seal(&json, AAD)
            .ok()
            .map(|b| URL_SAFE_NO_PAD.encode(b))
    }

    /// The flow, only when the cookie is intact, not expired and its state equals the one
    /// the provider sent back.
    pub fn open(vault: &SecretBox, cookie: &str, state: &str, now: i64) -> Option<Flow> {
        let sealed = URL_SAFE_NO_PAD.decode(cookie).ok()?;
        let flow: Flow = serde_json::from_slice(&vault.open(&sealed, AAD).ok()?).ok()?;
        (flow.expires > now && ct_eq(&flow.state, state)).then_some(flow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> SecretBox {
        SecretBox::from_key_bytes(&crate::auth::token::random_bytes::<32>().unwrap()).unwrap()
    }

    #[test]
    fn a_sealed_flow_opens_with_the_right_state_only() {
        let v = vault();
        let (f, challenge) = Flow::new("https://panel.example/login/oidc/callback", 1000).unwrap();
        assert_eq!(challenge, super::super::pkce::challenge_of(&f.verifier));
        let c = f.seal(&v).unwrap();
        assert!(!c.contains(&f.verifier) && !c.contains(&f.nonce));
        assert_eq!(Flow::open(&v, &c, &f.state, 1001), Some(f.clone()));
        assert_eq!(Flow::open(&v, &c, "other-state", 1001), None);
        assert_eq!(Flow::open(&v, &c, "", 1001), None);
    }

    #[test]
    fn an_expired_forged_or_foreign_cookie_is_refused() {
        let v = vault();
        let (f, _) = Flow::new("https://panel.example/x", 1000).unwrap();
        let c = f.seal(&v).unwrap();
        assert_eq!(Flow::open(&v, &c, &f.state, 1000 + FLOW_TTL_SECS), None);
        assert_eq!(Flow::open(&vault(), &c, &f.state, 1001), None);
        assert_eq!(Flow::open(&v, "AAAA", &f.state, 1001), None);
        let mut bad = c.clone();
        bad.push('A');
        assert_eq!(Flow::open(&v, &bad, &f.state, 1001), None);
    }

    #[test]
    fn every_flow_has_its_own_state_nonce_and_verifier() {
        let (a, _) = Flow::new("r", 0).unwrap();
        let (b, _) = Flow::new("r", 0).unwrap();
        assert!(a.state != b.state && a.nonce != b.nonce && a.verifier != b.verifier);
        assert_ne!(a.state, a.nonce);
    }
}
