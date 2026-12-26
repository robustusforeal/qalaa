//! The basic auth check the proxy runs for a domain. The password is verified against the
//! stored Argon2 hash and the user name is compared in constant time; both are always
//! evaluated, so a wrong user name takes as long as a wrong password.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use subtle::ConstantTimeEq;

use crate::passhash;
use crate::proxy::config::BasicAuth;

/// Longest `Authorization` header value looked at. A longer one is refused unread.
pub const MAX_HEADER_BYTES: usize = 1024;

/// `Basic base64(user:password)`, or `None` for anything else.
pub fn parse_basic(header: &str) -> Option<(String, String)> {
    if header.len() > MAX_HEADER_BYTES {
        return None;
    }
    let (scheme, rest) = header.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = STANDARD.decode(rest.trim()).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_owned(), pass.to_owned()))
}

/// True when the header carries the right user and password. Slow by design (Argon2):
/// call it off the async worker.
pub fn check(auth: &BasicAuth, header: Option<&str>) -> bool {
    let Some((user, pass)) = header.and_then(parse_basic) else {
        return false;
    };
    let user_ok = bool::from(user.as_bytes().ct_eq(auth.user.as_bytes()));
    let pass_ok = passhash::verify(&pass, &auth.hash);
    user_ok & pass_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rand_pw() -> String {
        use std::hash::{BuildHasher, Hasher};
        let s = std::collections::hash_map::RandomState::new();
        let mut a = s.build_hasher();
        a.write_u8(1);
        let mut b = s.build_hasher();
        b.write_u8(2);
        format!("{:016x}{:016x}", a.finish(), b.finish())
    }

    fn auth(pw: &str) -> BasicAuth {
        BasicAuth {
            user: "ops".into(),
            hash: passhash::hash(pw).unwrap(),
        }
    }

    fn header(user: &str, pass: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{user}:{pass}")))
    }

    #[test]
    fn the_right_credentials_pass_and_every_other_form_fails() {
        let (pw, wrong) = (rand_pw(), rand_pw());
        let a = auth(&pw);
        assert!(check(&a, Some(&header("ops", &pw))));
        assert!(check(
            &a,
            Some(&header("ops", &pw).replace("Basic", "basic"))
        ));
        assert!(!check(&a, Some(&header("ops", &wrong))));
        assert!(!check(&a, Some(&header("admin", &pw))));
        assert!(!check(&a, Some(&header("OPS", &pw))));
        for bad in [
            "",
            "Basic",
            "Basic !!!",
            "Bearer abc",
            "Basic b3Bz",
            &format!("Basic {}", STANDARD.encode("no-colon")),
            &format!("Basic {}", "A".repeat(MAX_HEADER_BYTES)),
        ] {
            assert!(!check(&a, Some(bad)), "{bad:?}");
        }
        assert!(!check(&a, None));
    }

    #[test]
    fn a_password_may_hold_colons() {
        let (u, p) = parse_basic(&header("ops", "a:b:c")).unwrap();
        assert_eq!((u.as_str(), p.as_str()), ("ops", "a:b:c"));
    }
}
