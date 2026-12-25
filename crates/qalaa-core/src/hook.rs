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

/// Gitea and Forgejo: the lowercase hex HMAC-SHA256 of the body, with no prefix, in
/// `X-Gitea-Signature`.
pub fn gitea_signature_ok(secret: &[u8], body: &[u8], header: Option<&str>) -> bool {
    let Some(given) = header else {
        return false;
    };
    ct_eq(
        &hex(&hmac_sha256(secret, body)),
        &given.trim().to_ascii_lowercase(),
    )
}

/// GitLab sends the secret itself in `X-GitLab-Token`. Both sides are hashed first, so the
/// comparison has the same length and takes the same time wherever they differ.
pub fn token_ok(secret: &[u8], header: Option<&str>) -> bool {
    let Some(given) = header else {
        return false;
    };
    ct_eq(
        &hex(&Sha256::digest(secret)),
        &hex(&Sha256::digest(given.trim().as_bytes())),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHost {
    GitHub,
    Gitea,
    GitLab,
}

impl GitHost {
    pub fn as_str(self) -> &'static str {
        match self {
            GitHost::GitHub => "github",
            GitHost::Gitea => "gitea",
            GitHost::GitLab => "gitlab",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Ping,
    Push,
    /// A pull request (GitHub, Gitea) or merge request (GitLab) event.
    PullRequest,
    Other,
}

/// What the headers of one delivery say. The host is the first of GitHub, Gitea, GitLab
/// whose credential header is present; the credential of the others is ignored, so a request
/// with several headers is judged by one fixed rule and cannot pick the weakest check.
#[derive(Debug, Clone, Copy)]
pub struct Incoming<'a> {
    pub host: GitHost,
    /// `None` when the credential header was present but unreadable: it never verifies.
    credential: Option<&'a str>,
    event: Option<&'a str>,
    pub delivery: Option<&'a str>,
}

/// Reads the delivery headers through `get`, which looks a lowercase header name up:
/// `None` when the header is absent, `Some(None)` when it is present but not readable text.
/// The host is chosen by presence alone, so an unreadable credential still decides (and
/// then never verifies). `None` when no credential header is there at all.
pub fn identify<'a>(get: impl Fn(&str) -> Option<Option<&'a str>>) -> Option<Incoming<'a>> {
    let text = |n: &str| get(n).flatten();
    let (host, credential) = if let Some(c) = get("x-hub-signature-256") {
        (GitHost::GitHub, c)
    } else if let Some(c) = get("x-gitea-signature") {
        (GitHost::Gitea, c)
    } else {
        (GitHost::GitLab, get("x-gitlab-token")?)
    };
    let (event, delivery) = match host {
        GitHost::GitHub => (text("x-github-event"), text("x-github-delivery")),
        GitHost::Gitea => (text("x-gitea-event"), text("x-gitea-delivery")),
        GitHost::GitLab => (
            text("x-gitlab-event"),
            text("x-gitlab-event-uuid").or_else(|| text("idempotency-key")),
        ),
    };
    Some(Incoming {
        host,
        credential,
        event,
        delivery,
    })
}

impl Incoming<'_> {
    /// True only when the credential of this host matches the body and the secret.
    pub fn verified(&self, secret: &[u8], body: &[u8]) -> bool {
        match self.host {
            GitHost::GitHub => signature_ok(secret, body, self.credential),
            GitHost::Gitea => gitea_signature_ok(secret, body, self.credential),
            GitHost::GitLab => token_ok(secret, self.credential),
        }
    }

    pub fn kind(&self) -> EventKind {
        match (self.host, self.event) {
            (GitHost::GitHub, Some("ping")) => EventKind::Ping,
            (GitHost::GitHub | GitHost::Gitea, Some("push")) => EventKind::Push,
            (GitHost::GitLab, Some("Push Hook")) => EventKind::Push,
            (GitHost::GitHub | GitHost::Gitea, Some("pull_request")) => EventKind::PullRequest,
            (GitHost::GitLab, Some("Merge Request Hook")) => EventKind::PullRequest,
            _ => EventKind::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"a-long-enough-secret";
    const BODY: &[u8] = br#"{"ref":"refs/heads/main"}"#;

    fn headers<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<Option<&'a str>> {
        move |n| pairs.iter().find(|(k, _)| *k == n).map(|(_, v)| Some(*v))
    }

    #[test]
    fn an_unreadable_first_credential_still_decides_and_never_verifies() {
        let token = "a-long-enough-secret";
        // GitHub signature present but not text, a valid GitLab token beside it.
        let get = |n: &str| match n {
            "x-hub-signature-256" => Some(None),
            "x-gitlab-token" => Some(Some(token)),
            _ => None,
        };
        let i = identify(get).unwrap();
        assert_eq!(i.host, GitHost::GitHub);
        assert!(!i.verified(SECRET, BODY));
        // The same for the Gitea header.
        let get = |n: &str| match n {
            "x-gitea-signature" => Some(None),
            "x-gitlab-token" => Some(Some(token)),
            _ => None,
        };
        let i = identify(get).unwrap();
        assert_eq!(i.host, GitHost::Gitea);
        assert!(!i.verified(SECRET, BODY));
        // An unreadable GitLab token is refused too, and no header at all is None.
        let get = |n: &str| (n == "x-gitlab-token").then_some(None);
        assert!(!identify(get).unwrap().verified(SECRET, BODY));
        assert!(identify(|_: &str| None).is_none());
    }

    #[test]
    fn gitea_takes_a_bare_hex_hmac_and_nothing_else() {
        let good = hex(&hmac_sha256(SECRET, BODY));
        assert!(gitea_signature_ok(SECRET, BODY, Some(&good)));
        assert!(gitea_signature_ok(
            SECRET,
            BODY,
            Some(&format!(" {} ", good.to_ascii_uppercase()))
        ));
        assert!(!gitea_signature_ok(SECRET, BODY, None));
        assert!(!gitea_signature_ok(SECRET, BODY, Some("")));
        assert!(!gitea_signature_ok(SECRET, b"other", Some(&good)));
        assert!(!gitea_signature_ok(
            b"other-secret-value!!",
            BODY,
            Some(&good)
        ));
        assert!(
            !gitea_signature_ok(SECRET, BODY, Some(&format!("sha256={good}"))),
            "the GitHub prefix is not the Gitea format"
        );
        assert!(!gitea_signature_ok(SECRET, BODY, Some(&good[1..])));
    }

    #[test]
    fn gitlab_compares_the_token_itself() {
        assert!(token_ok(SECRET, Some("a-long-enough-secret")));
        assert!(token_ok(SECRET, Some("  a-long-enough-secret ")));
        for bad in [
            "",
            "a-long-enough-secre",
            "a-long-enough-secretx",
            "A-LONG-ENOUGH-SECRET",
        ] {
            assert!(!token_ok(SECRET, Some(bad)), "{bad:?}");
        }
        assert!(!token_ok(SECRET, None));
    }

    #[test]
    fn the_host_is_the_first_credential_header_in_a_fixed_order() {
        let gh = signature_header(SECRET, BODY);
        let gt = hex(&hmac_sha256(SECRET, BODY));
        let all = [
            ("x-gitlab-token", "a-long-enough-secret"),
            ("x-gitea-signature", gt.as_str()),
            ("x-hub-signature-256", gh.as_str()),
        ];
        assert_eq!(identify(headers(&all)).unwrap().host, GitHost::GitHub);
        assert_eq!(identify(headers(&all[..2])).unwrap().host, GitHost::Gitea);
        assert_eq!(identify(headers(&all[..1])).unwrap().host, GitHost::GitLab);
        assert!(identify(headers(&[])).is_none());
        assert!(identify(headers(&[("x-github-event", "push")])).is_none());
    }

    #[test]
    fn a_failing_first_header_is_not_rescued_by_a_valid_later_one() {
        // A bad GitHub signature next to the right GitLab token is judged as GitHub: refused.
        let pairs = [
            ("x-hub-signature-256", "sha256=00"),
            ("x-gitlab-token", "a-long-enough-secret"),
        ];
        let i = identify(headers(&pairs)).unwrap();
        assert_eq!(i.host, GitHost::GitHub);
        assert!(!i.verified(SECRET, BODY));
    }

    #[test]
    fn each_host_verifies_with_its_own_format() {
        let gh = signature_header(SECRET, BODY);
        let gt = hex(&hmac_sha256(SECRET, BODY));
        let github = [("x-hub-signature-256", gh.as_str())];
        let gitea = [("x-gitea-signature", gt.as_str())];
        let gitlab = [("x-gitlab-token", "a-long-enough-secret")];
        for pairs in [&github[..], &gitea[..], &gitlab[..]] {
            let i = identify(headers(pairs)).unwrap();
            assert!(i.verified(SECRET, BODY), "{:?}", i.host);
            assert!(!i.verified(b"other-secret-value!!", BODY), "{:?}", i.host);
        }
        // A format of one host under the header of another never verifies.
        let crossed = [("x-gitea-signature", gh.as_str())];
        assert!(!identify(headers(&crossed)).unwrap().verified(SECRET, BODY));
        let crossed = [("x-gitlab-token", gt.as_str())];
        assert!(!identify(headers(&crossed)).unwrap().verified(SECRET, BODY));
        // Gitea and GitHub bind the body, GitLab does not.
        assert!(
            !identify(headers(&gitea))
                .unwrap()
                .verified(SECRET, b"other")
        );
        assert!(
            identify(headers(&gitlab))
                .unwrap()
                .verified(SECRET, b"other")
        );
    }

    #[test]
    fn events_and_delivery_ids_are_read_per_host() {
        let gh = [
            ("x-hub-signature-256", "x"),
            ("x-github-event", "push"),
            ("x-github-delivery", "d1"),
        ];
        let i = identify(headers(&gh)).unwrap();
        assert_eq!((i.kind(), i.delivery), (EventKind::Push, Some("d1")));
        let ping = [("x-hub-signature-256", "x"), ("x-github-event", "ping")];
        assert_eq!(identify(headers(&ping)).unwrap().kind(), EventKind::Ping);

        let gitea = [
            ("x-gitea-signature", "x"),
            ("x-gitea-event", "push"),
            ("x-gitea-delivery", "d2"),
        ];
        let i = identify(headers(&gitea)).unwrap();
        assert_eq!((i.kind(), i.delivery), (EventKind::Push, Some("d2")));
        let not_push = [("x-gitea-signature", "x"), ("x-gitea-event", "create")];
        assert_eq!(
            identify(headers(&not_push)).unwrap().kind(),
            EventKind::Other
        );

        let lab = [
            ("x-gitlab-token", "x"),
            ("x-gitlab-event", "Push Hook"),
            ("x-gitlab-event-uuid", "u1"),
            ("idempotency-key", "k1"),
        ];
        let i = identify(headers(&lab)).unwrap();
        assert_eq!((i.kind(), i.delivery), (EventKind::Push, Some("u1")));
        let fallback = [("x-gitlab-token", "x"), ("idempotency-key", "k1")];
        assert_eq!(identify(headers(&fallback)).unwrap().delivery, Some("k1"));
        let tag = [("x-gitlab-token", "x"), ("x-gitlab-event", "Tag Push Hook")];
        assert_eq!(identify(headers(&tag)).unwrap().kind(), EventKind::Other);
        // Another host's event name does not count under this host.
        let mixed = [("x-gitlab-token", "x"), ("x-github-event", "push")];
        assert_eq!(identify(headers(&mixed)).unwrap().kind(), EventKind::Other);
    }

    #[test]
    fn pull_and_merge_requests_are_their_own_kind() {
        let pr = |sig: &'static str, ev_header: &'static str, ev: &'static str| {
            [(sig, "x"), (ev_header, ev)]
        };
        let gh = pr("x-hub-signature-256", "x-github-event", "pull_request");
        assert_eq!(
            identify(headers(&gh)).unwrap().kind(),
            EventKind::PullRequest
        );
        let gt = pr("x-gitea-signature", "x-gitea-event", "pull_request");
        assert_eq!(
            identify(headers(&gt)).unwrap().kind(),
            EventKind::PullRequest
        );
        let gl = pr("x-gitlab-token", "x-gitlab-event", "Merge Request Hook");
        assert_eq!(
            identify(headers(&gl)).unwrap().kind(),
            EventKind::PullRequest
        );
        let wrong = pr("x-gitlab-token", "x-gitlab-event", "pull_request");
        assert_eq!(identify(headers(&wrong)).unwrap().kind(), EventKind::Other);
    }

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
