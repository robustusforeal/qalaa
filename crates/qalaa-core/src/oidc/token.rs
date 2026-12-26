//! Verification of the provider's ID token. Only RS256 and ES256 are accepted; `none`,
//! the HMAC family and everything else are refused before any key is looked at. The
//! signature primitives are `ring`'s. Claims are read only after the signature is valid.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::Value;

use super::rules::normalize_email;
use crate::auth::token::ct_eq;

/// How far a clock may be off, in seconds, before `exp` or `nbf` count against the token.
pub const CLOCK_SKEW_SECS: i64 = 60;
const MAX_TOKEN_BYTES: usize = 16 * 1024;
pub const MAX_GROUPS: usize = 200;
const MAX_GROUP_CHARS: usize = 200;

/// Why a token was refused. Never shown to the visitor; only the short code is audited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    #[error("malformed token")]
    Malformed,
    #[error("algorithm not allowed")]
    Algorithm,
    #[error("no matching key")]
    NoKey,
    #[error("bad signature")]
    Signature,
    #[error("wrong issuer")]
    Issuer,
    #[error("wrong audience")]
    Audience,
    #[error("expired")]
    Expired,
    #[error("not valid yet")]
    NotYetValid,
    #[error("wrong nonce")]
    Nonce,
    #[error("no subject")]
    Subject,
    #[error("no email")]
    EmailMissing,
    #[error("email not verified")]
    EmailUnverified,
}

impl IdError {
    /// Fixed word for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            IdError::Malformed => "token_malformed",
            IdError::Algorithm => "token_algorithm",
            IdError::NoKey => "token_no_key",
            IdError::Signature => "token_signature",
            IdError::Issuer => "token_issuer",
            IdError::Audience => "token_audience",
            IdError::Expired => "token_expired",
            IdError::NotYetValid => "token_not_yet_valid",
            IdError::Nonce => "token_nonce",
            IdError::Subject => "token_subject",
            IdError::EmailMissing => "email_missing",
            IdError::EmailUnverified => "email_unverified",
        }
    }
}

/// One key of the provider's JWKS. Fields of key types we do not use stay empty.
#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    use_: Option<String>,
    n: Option<String>,
    e: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Jwks {
    keys: Vec<Jwk>,
}

pub fn parse_jwks(bytes: &[u8]) -> Result<Jwks, IdError> {
    serde_json::from_slice(bytes).map_err(|_| IdError::Malformed)
}

/// What the callback expects to find in the token.
pub struct Expect<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub groups_claim: &'a str,
    /// Unix seconds.
    pub now: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub subject: String,
    /// Lowercase, already checked for shape.
    pub email: String,
    pub groups: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Alg {
    Rs256,
    Es256,
}

fn b64(s: &str) -> Result<Vec<u8>, IdError> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| IdError::Malformed)
}

fn key_fits(k: &Jwk, alg: Alg, kid: Option<&str>) -> bool {
    let kty = match alg {
        Alg::Rs256 => "RSA",
        Alg::Es256 => "EC",
    };
    let alg_name = match alg {
        Alg::Rs256 => "RS256",
        Alg::Es256 => "ES256",
    };
    k.kty == kty
        && k.use_.as_deref().is_none_or(|u| u == "sig")
        && k.alg.as_deref().is_none_or(|a| a == alg_name)
        && kid.is_none_or(|id| k.kid.as_deref() == Some(id))
}

fn signature_ok(k: &Jwk, alg: Alg, msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        Alg::Rs256 => {
            let (Some(n), Some(e)) = (k.n.as_deref(), k.e.as_deref()) else {
                return false;
            };
            let (Ok(n), Ok(e)) = (b64(n), b64(e)) else {
                return false;
            };
            // The 2048 to 8192 bit range is part of this verifier: weaker keys are refused.
            RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .is_ok()
        }
        Alg::Es256 => {
            let (Some(x), Some(y)) = (k.x.as_deref(), k.y.as_deref()) else {
                return false;
            };
            let (Ok(x), Ok(y)) = (b64(x), b64(y)) else {
                return false;
            };
            if k.crv.as_deref() != Some("P-256") || x.len() != 32 || y.len() != 32 {
                return false;
            }
            let mut point = vec![0x04];
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(msg, sig)
                .is_ok()
        }
    }
}

fn audience_ok(claims: &Value, client_id: &str) -> bool {
    match &claims["aud"] {
        Value::String(a) => a == client_id,
        Value::Array(list) => {
            let has = list.iter().any(|a| a.as_str() == Some(client_id));
            // With several audiences the token must say which party it was issued to.
            has && (list.len() == 1 || claims["azp"].as_str() == Some(client_id))
        }
        _ => false,
    }
}

fn verified_email(claims: &Value) -> Result<String, IdError> {
    let raw = claims["email"].as_str().ok_or(IdError::EmailMissing)?;
    let email = normalize_email(raw).ok_or(IdError::EmailMissing)?;
    match &claims["email_verified"] {
        Value::Bool(true) => Ok(email),
        // Some providers send the word instead of the boolean.
        Value::String(s) if s == "true" => Ok(email),
        _ => Err(IdError::EmailUnverified),
    }
}

fn groups_of(claims: &Value, name: &str) -> Vec<String> {
    fn short(g: &str) -> bool {
        g.chars().count() <= MAX_GROUP_CHARS
    }
    match &claims[name] {
        Value::String(g) if short(g) => vec![g.clone()],
        Value::Array(list) => list
            .iter()
            .filter_map(Value::as_str)
            .filter(|g| short(g))
            .map(str::to_owned)
            .take(MAX_GROUPS)
            .collect(),
        _ => Vec::new(),
    }
}

/// Checks the signature first, then `iss`, `aud`, `exp`, `nbf`, `nonce` and the verified
/// email, and returns who the token is about.
pub fn verify_id_token(token: &str, jwks: &Jwks, exp: &Expect<'_>) -> Result<Identity, IdError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(IdError::Malformed);
    }
    let parts: Vec<&str> = token.split('.').collect();
    let [head, body, sig] = parts[..] else {
        return Err(IdError::Malformed);
    };
    let header: Value = serde_json::from_slice(&b64(head)?).map_err(|_| IdError::Malformed)?;
    let alg = match header["alg"].as_str() {
        Some("RS256") => Alg::Rs256,
        Some("ES256") => Alg::Es256,
        _ => return Err(IdError::Algorithm),
    };
    let kid = header["kid"].as_str();
    let mut fitting = jwks
        .keys
        .iter()
        .filter(|k| key_fits(k, alg, kid))
        .peekable();
    if fitting.peek().is_none() {
        return Err(IdError::NoKey);
    }
    let signed = &token[..head.len() + 1 + body.len()];
    let sig = b64(sig)?;
    if !fitting.any(|k| signature_ok(k, alg, signed.as_bytes(), &sig)) {
        return Err(IdError::Signature);
    }
    let claims: Value = serde_json::from_slice(&b64(body)?).map_err(|_| IdError::Malformed)?;
    if claims["iss"].as_str() != Some(exp.issuer) {
        return Err(IdError::Issuer);
    }
    if !audience_ok(&claims, exp.client_id) {
        return Err(IdError::Audience);
    }
    let expiry = claims["exp"].as_i64().ok_or(IdError::Malformed)?;
    if expiry.saturating_add(CLOCK_SKEW_SECS) <= exp.now {
        return Err(IdError::Expired);
    }
    let early = |name: &str| {
        claims[name]
            .as_i64()
            .is_some_and(|t| t.saturating_sub(CLOCK_SKEW_SECS) > exp.now)
    };
    if early("nbf") || early("iat") {
        return Err(IdError::NotYetValid);
    }
    if !claims["nonce"]
        .as_str()
        .is_some_and(|n| ct_eq(n, exp.nonce))
    {
        return Err(IdError::Nonce);
    }
    let subject = claims["sub"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 255)
        .ok_or(IdError::Subject)?;
    Ok(Identity {
        subject: subject.to_owned(),
        email: verified_email(&claims)?,
        groups: groups_of(&claims, exp.groups_claim),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair};
    use serde_json::json;

    const ISS: &str = "https://login.example.com";
    const CLIENT: &str = "client-1";
    const NONCE: &str = "nonce-1";
    const NOW: i64 = 1_800_000_000;

    /// A throwaway 2048 bit RSA key (PKCS#1 DER) made only for these tests.
    const RSA_DER_B64: &str = "MIIEowIBAAKCAQEAw/7j7Ne15TFjznOVRLJMVE5VEc0eqnkIlSACKjfObzVAHk8WN9JsrSpC0kakfR3/TgufRNMMh1hFMGV/kthwLl0DBu2r+O4IObzFOK3FSasMxyj/PBxJbEV6yX9SwK9rnQZNKcWLAkEXwl2TReYtNv5NstTyRny0G/sbuvolx7Tyk4A9nR+/5Txo27VNrpeDLl0TSKJHYy1cnrCHAtdTt+exqj2ao05ocg3+SX9GAQQ2CMUrsp84J8Z/sEWbTl/AJm1lHsFsjtg2nqK08rwK7Rrgh5Dob7jPs444ehudgo4Uuwc+AKMMCUDvrrlqJPhnPB9yyc3dB6lX5QnoWqZOlwIDAQABAoIBAAEz5bh/hGARLbByeMvbSj5JiBpxXKBQLijNcaX1AgvK/bHnQKwmsEBfHi+F0R7sGbPOvMiigOpYX32nXyE1ZHmBsZyPxc/jv2IspzXXVHrEwBx9bb+JLubUBae0jntHOE0A4RACDyh8N3CbvA/K6fkd62J5uGONWATvRWF1hS4qCoPPNP0Mfrsbq5i6WGtONoQUnlIEF3WxOP8TSatMl4lpvW/ss9MyY64iuVRxMhOiUyUbDSIgu9bpWrPUG0JTyLlfNMIy9v41cVWVIzgwZoOqWCfqeL5XyNxUEEnnZ2MKCRTG6qyMCEDTKGM7r6UGEm3ZJ3FS2oDXSgivlPQ9N9kCgYEA5AExANyWO4Ma8kAutZYv2zUiuyJ1GOn6WHcwGg8D7tMCHjHBUezhAOA3SsbXRBSgP2uEmD+FVZ8vgR33G55Ef7lxN+Dr9A2E67X9KRi5AenjPirocPs0FM3PXX6+TSoD7dRz9qV6zbF4dt1ujlo1Opmx0beBt9zKlGcmOeXyH5kCgYEA3A+RrGkFkqPdU/rwfIV9TnUOzbg3EETHoxpFfrh10b3I66JotdbcdH86PMs0/eTrsIgfAT8zXiTzwJp9wpFrGzG5XJ5yk6kLcN+lkPLC04ASTCfZYTASO7ownhsRza1AIRQyPFh6zd7J7ZaTnADWaDPu+3nd62+JpsG27Xt9fa8CgYAIaKbXAkukHDy1LHrMhaJ0Mix6vFWXOqHZ+2NRwrYBa9TLKkiX7eWKc7p2TokH4L7cN+nm94jCVKGa4HEJmreqAjvTtL7e/FSnoMmaZ2gDUw3ncAushwcvsTtxlkgMbn1AmzI/qXCy/1WTBK2cIGWQKLTvKBZnooPyHy/AuONKGQKBgQCt4luAOYgew/6aYlnueuh1u0dURLC12TNKbPLm28i1T9pYXv+QV9Pg9btF2GfqCx41YonlSVREmrxEv46J1LAmT9chGU594QBaU04XR8uspbFPndlF019E9K1/8PHTbIeU28mKJ3v5+oXih63hgkPpGMhIy5YQeBTzwHPUGVUinwKBgE0hlHidJT9IjSnR4cXEvidLUPcaGhp7EQoaFnv4tDT7Empv3S9Hv1exLFw2UcZgyRg6nMRL2VO+Q5y81qmv4rxxLsIHB/gyMt579OvmhRoMMS6pggl07UiDWq0bots3+cwgDzHaUbXQmG+zaCEB0eUyZvfBZKVTXhxZOmxujV/Y";

    fn enc(v: &Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    }

    fn good_claims() -> Value {
        json!({"iss": ISS, "aud": CLIENT, "sub": "u1", "exp": NOW + 600, "nonce": NONCE,
               "email": "Ann@Example.com", "email_verified": true, "groups": ["ops", "dev"]})
    }

    fn expect() -> Expect<'static> {
        Expect {
            issuer: ISS,
            client_id: CLIENT,
            nonce: NONCE,
            groups_claim: "groups",
            now: NOW,
        }
    }

    struct Rs {
        pair: RsaKeyPair,
    }

    impl Rs {
        fn new() -> Self {
            let der = base64::engine::general_purpose::STANDARD
                .decode(RSA_DER_B64)
                .unwrap();
            Self {
                pair: RsaKeyPair::from_der(&der).unwrap(),
            }
        }

        fn jwks(&self) -> Jwks {
            let k = RsaPublicKeyComponents::<Vec<u8>>::from(self.pair.public());
            let e = |b: Vec<u8>| URL_SAFE_NO_PAD.encode(b);
            let jwk = json!({"kty": "RSA", "kid": "r1", "n": e(k.n), "e": e(k.e)});
            parse_jwks(&serde_json::to_vec(&json!({"keys": [jwk]})).unwrap()).unwrap()
        }

        fn token(&self, header: &Value, claims: &Value) -> String {
            let signed = format!("{}.{}", enc(header), enc(claims));
            let mut sig = vec![0; self.pair.public().modulus_len()];
            self.pair
                .sign(
                    &signature::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    signed.as_bytes(),
                    &mut sig,
                )
                .unwrap();
            format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig))
        }
    }

    struct Ec {
        pair: EcdsaKeyPair,
    }

    impl Ec {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .unwrap();
            Self {
                pair: EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    pkcs8.as_ref(),
                    &rng,
                )
                .unwrap(),
            }
        }

        fn jwks(&self) -> Jwks {
            let p = self.pair.public_key().as_ref();
            let e = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
            let jwk = json!({"kty": "EC", "crv": "P-256", "kid": "e1", "x": e(&p[1..33]), "y": e(&p[33..65])});
            parse_jwks(&serde_json::to_vec(&json!({"keys": [jwk]})).unwrap()).unwrap()
        }

        fn token(&self, claims: &Value) -> String {
            let signed = format!(
                "{}.{}",
                enc(&json!({"alg": "ES256", "kid": "e1"})),
                enc(claims)
            );
            let sig = self
                .pair
                .sign(&SystemRandom::new(), signed.as_bytes())
                .unwrap();
            format!("{signed}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }
    }

    fn rs_header() -> Value {
        json!({"alg": "RS256", "kid": "r1"})
    }

    fn with(mut c: Value, k: &str, v: Value) -> Value {
        c[k] = v;
        c
    }

    #[test]
    fn a_good_rs256_token_gives_the_identity() {
        let rs = Rs::new();
        let id = verify_id_token(
            &rs.token(&rs_header(), &good_claims()),
            &rs.jwks(),
            &expect(),
        )
        .unwrap();
        assert_eq!(id.email, "ann@example.com");
        assert_eq!(id.subject, "u1");
        assert_eq!(id.groups, vec!["ops", "dev"]);
    }

    #[test]
    fn a_good_es256_token_is_accepted_and_a_foreign_key_is_not() {
        let (a, b) = (Ec::new(), Ec::new());
        let t = a.token(&good_claims());
        assert!(verify_id_token(&t, &a.jwks(), &expect()).is_ok());
        assert_eq!(
            verify_id_token(&t, &b.jwks(), &expect()),
            Err(IdError::Signature)
        );
    }

    #[test]
    fn a_tampered_payload_fails_the_signature() {
        let rs = Rs::new();
        let t = rs.token(&rs_header(), &good_claims());
        let parts: Vec<&str> = t.split('.').collect();
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            enc(&with(good_claims(), "email", json!("boss@example.com"))),
            parts[2]
        );
        assert_eq!(
            verify_id_token(&forged, &rs.jwks(), &expect()),
            Err(IdError::Signature)
        );
    }

    #[test]
    fn an_issuer_with_a_trailing_slash_matches_only_itself() {
        let rs = Rs::new();
        let slash = "https://login.example.com/";
        let t = rs.token(&rs_header(), &with(good_claims(), "iss", json!(slash)));
        let with_slash = Expect {
            issuer: slash,
            ..expect()
        };
        assert!(verify_id_token(&t, &rs.jwks(), &with_slash).is_ok());
        assert_eq!(
            verify_id_token(&t, &rs.jwks(), &expect()),
            Err(IdError::Issuer)
        );
    }

    #[test]
    fn wrong_issuer_audience_or_nonce_is_refused() {
        let rs = Rs::new();
        let check = |claims: Value| {
            verify_id_token(&rs.token(&rs_header(), &claims), &rs.jwks(), &expect())
        };
        assert_eq!(
            check(with(
                good_claims(),
                "iss",
                json!("https://evil.example.com")
            )),
            Err(IdError::Issuer)
        );
        assert_eq!(
            check(with(good_claims(), "aud", json!("someone-else"))),
            Err(IdError::Audience)
        );
        assert_eq!(
            check(with(good_claims(), "aud", json!([CLIENT, "other"]))),
            Err(IdError::Audience)
        );
        assert_eq!(
            check(with(good_claims(), "nonce", json!("replayed"))),
            Err(IdError::Nonce)
        );
        let mut no_nonce = good_claims();
        no_nonce.as_object_mut().unwrap().remove("nonce");
        assert_eq!(check(no_nonce), Err(IdError::Nonce));
    }

    #[test]
    fn several_audiences_need_the_matching_authorized_party() {
        let rs = Rs::new();
        let mut c = with(good_claims(), "aud", json!([CLIENT, "other"]));
        c["azp"] = json!(CLIENT);
        assert!(verify_id_token(&rs.token(&rs_header(), &c), &rs.jwks(), &expect()).is_ok());
    }

    #[test]
    fn an_expired_token_is_refused_but_small_clock_skew_is_allowed() {
        let rs = Rs::new();
        let at = |exp: i64| {
            verify_id_token(
                &rs.token(&rs_header(), &with(good_claims(), "exp", json!(exp))),
                &rs.jwks(),
                &expect(),
            )
        };
        assert_eq!(at(NOW - 3600), Err(IdError::Expired));
        assert_eq!(at(NOW - CLOCK_SKEW_SECS), Err(IdError::Expired));
        assert!(at(NOW - CLOCK_SKEW_SECS + 1).is_ok());
    }

    #[test]
    fn a_token_from_the_future_is_refused() {
        let rs = Rs::new();
        let c = with(good_claims(), "nbf", json!(NOW + 3600));
        assert_eq!(
            verify_id_token(&rs.token(&rs_header(), &c), &rs.jwks(), &expect()),
            Err(IdError::NotYetValid)
        );
    }

    #[test]
    fn algorithm_none_and_hmac_are_refused_even_with_a_matching_signature_field() {
        let rs = Rs::new();
        for alg in ["none", "HS256", "HS384", "RS384", "PS256", "ES384", "EdDSA"] {
            let t = rs.token(&json!({"alg": alg, "kid": "r1"}), &good_claims());
            assert_eq!(
                verify_id_token(&t, &rs.jwks(), &expect()),
                Err(IdError::Algorithm),
                "{alg}"
            );
        }
        let unsigned = format!("{}.{}.", enc(&json!({"alg": "none"})), enc(&good_claims()));
        assert_eq!(
            verify_id_token(&unsigned, &rs.jwks(), &expect()),
            Err(IdError::Algorithm)
        );
    }

    #[test]
    fn an_hmac_token_signed_with_the_public_key_bytes_is_refused() {
        // The classic confusion attack: HS256 keyed with the public modulus.
        let rs = Rs::new();
        let t = format!(
            "{}.{}.{}",
            enc(&json!({"alg": "HS256", "kid": "r1"})),
            enc(&good_claims()),
            URL_SAFE_NO_PAD.encode([7u8; 32])
        );
        assert_eq!(
            verify_id_token(&t, &rs.jwks(), &expect()),
            Err(IdError::Algorithm)
        );
    }

    #[test]
    fn an_unverified_or_missing_email_is_refused() {
        let rs = Rs::new();
        let check = |claims: Value| {
            verify_id_token(&rs.token(&rs_header(), &claims), &rs.jwks(), &expect())
        };
        assert_eq!(
            check(with(good_claims(), "email_verified", json!(false))),
            Err(IdError::EmailUnverified)
        );
        assert_eq!(
            check(with(good_claims(), "email_verified", json!("false"))),
            Err(IdError::EmailUnverified)
        );
        let mut missing = good_claims();
        missing.as_object_mut().unwrap().remove("email_verified");
        assert_eq!(check(missing), Err(IdError::EmailUnverified));
        assert_eq!(
            check(with(good_claims(), "email", json!("not an email"))),
            Err(IdError::EmailMissing)
        );
        assert!(check(with(good_claims(), "email_verified", json!("true"))).is_ok());
    }

    #[test]
    fn a_kid_that_matches_no_key_and_junk_tokens_are_refused() {
        let rs = Rs::new();
        let t = rs.token(&json!({"alg": "RS256", "kid": "other"}), &good_claims());
        assert_eq!(
            verify_id_token(&t, &rs.jwks(), &expect()),
            Err(IdError::NoKey)
        );
        for junk in ["", "a.b", "a.b.c.d", "!!.!!.!!"] {
            assert!(verify_id_token(junk, &rs.jwks(), &expect()).is_err());
        }
    }

    #[test]
    fn a_rsa_key_sent_for_an_es256_token_does_not_fit() {
        let (rs, ec) = (Rs::new(), Ec::new());
        let t = ec.token(&good_claims());
        assert_eq!(
            verify_id_token(&t, &rs.jwks(), &expect()),
            Err(IdError::NoKey)
        );
    }
}
