//! Where certificates and the ACME account live on the volume, and when a certificate
//! is due for renewal.
//!
//! ```text
//! <dir>/acme/account.json          account credentials (mode 600)
//! <dir>/certs/<host>/fullchain.pem certificate chain
//! <dir>/certs/<host>/privkey.pem   private key (mode 600)
//! ```

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qalaa_core::proxy::config::Hostname;

use crate::files::write_atomic;

/// A certificate with this long or less left is renewed, which leaves a month for retries.
pub const RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 3600);

#[derive(Debug, Clone)]
pub struct CertDir {
    root: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum CertError {
    #[error("not a valid hostname")]
    Host,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl CertDir {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn account_file(&self) -> PathBuf {
        self.root.join("acme").join("account.json")
    }

    pub fn config_file(&self) -> PathBuf {
        self.root.join("routes.json")
    }

    pub fn loaded_file(&self) -> PathBuf {
        self.root.join("loaded.sha256")
    }

    pub fn status_file(&self) -> PathBuf {
        self.root.join("status.json")
    }

    /// The directory of one host. The name is validated first, so it can never hold a
    /// path separator or `..`.
    fn host_dir(&self, host: &str) -> Result<PathBuf, CertError> {
        let h = Hostname::parse(host).map_err(|_| CertError::Host)?;
        Ok(self.root.join("certs").join(h.as_str()))
    }

    pub fn chain_file(&self, host: &str) -> Result<PathBuf, CertError> {
        Ok(self.host_dir(host)?.join("fullchain.pem"))
    }

    pub fn key_file(&self, host: &str) -> Result<PathBuf, CertError> {
        Ok(self.host_dir(host)?.join("privkey.pem"))
    }

    /// Key first, then the chain: a reader that sees a chain always finds its key.
    pub fn store(&self, host: &str, chain_pem: &str, key_pem: &str) -> Result<(), CertError> {
        write_atomic(&self.key_file(host)?, key_pem.as_bytes(), true)?;
        write_atomic(&self.chain_file(host)?, chain_pem.as_bytes(), false)?;
        Ok(())
    }

    /// The validity dates of the stored leaf certificate, or `None` if there is no key, no
    /// chain, or the chain cannot be read. No file time is looked at.
    pub fn validity(&self, host: &str) -> Option<Validity> {
        self.key_file(host).ok()?.metadata().ok()?;
        leaf_validity(&std::fs::read(self.chain_file(host).ok()?).ok()?)
    }

    /// A missing or unreadable certificate is issued again; a readable one is renewed when
    /// it has `RENEW_BEFORE` or less left.
    pub fn needs_issue(&self, host: &str, now: SystemTime) -> bool {
        self.validity(host)
            .is_none_or(|v| v.not_after <= epoch(now) + RENEW_BEFORE.as_secs())
    }

    /// Deletes the directory (key and chain) of every host that is not in `keep`. Only real
    /// directories named like a host are touched, so a stray file or a link is left alone.
    /// Returns the host names removed.
    pub fn remove_unlisted<'a>(&self, keep: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        let keep: HashSet<String> = keep
            .into_iter()
            .filter_map(|h| Hostname::parse(h).ok())
            .map(|h| h.as_str().to_owned())
            .collect();
        let Ok(entries) = std::fs::read_dir(self.root.join("certs")) else {
            return Vec::new();
        };
        let mut removed = Vec::new();
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if !is_dir || Hostname::parse(&name).is_err() || keep.contains(&name) {
                continue;
            }
            match std::fs::remove_dir_all(entry.path()) {
                Ok(()) => removed.push(name),
                Err(e) => tracing::error!("certificate directory of {name} not removed: {e}"),
            }
        }
        removed
    }
}

/// Validity of a certificate, seconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    pub not_before: u64,
    pub not_after: u64,
}

/// Reads notBefore and notAfter of the first (leaf) certificate of a PEM chain.
pub fn leaf_validity(chain_pem: &[u8]) -> Option<Validity> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(chain_pem).ok()?;
    let cert = pem.parse_x509().ok()?;
    let v = cert.validity();
    Some(Validity {
        not_before: u64::try_from(v.not_before.timestamp()).ok()?,
        not_after: u64::try_from(v.not_after.timestamp()).ok()?,
    })
}

fn epoch(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A self-signed certificate for `host` valid from 2030-01-01 to 2030-04-01.
/// Returns (chain pem, key pem).
#[cfg(test)]
pub(crate) fn test_pem(host: &str) -> (String, String) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2030, 1, 1);
    params.not_after = rcgen::date_time_ymd(2030, 4, 1);
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::scratch_dir;

    #[test]
    fn hostile_names_never_become_paths() {
        let c = CertDir::new("/data");
        for bad in [
            "../etc",
            "a/b.com",
            "..",
            "",
            "a.com/../x",
            "a b.com",
            "1.2.3.4",
        ] {
            assert!(
                c.chain_file(bad).is_err() && c.key_file(bad).is_err(),
                "{bad:?}"
            );
        }
        let p = c.chain_file("A.Example.com").unwrap();
        assert!(
            p.ends_with("certs/a.example.com/fullchain.pem")
                || p.ends_with("certs\\a.example.com\\fullchain.pem")
        );
    }

    /// `days` before the certificate's notAfter (negative: after it).
    fn days_left(v: Validity, days: i64) -> SystemTime {
        let end = UNIX_EPOCH + Duration::from_secs(v.not_after);
        let d = Duration::from_secs(days.unsigned_abs() * 86_400);
        if days >= 0 { end - d } else { end + d }
    }

    #[test]
    fn renewal_follows_the_certificate_expiry_with_thirty_days_left() {
        let d = scratch_dir("certs");
        let c = CertDir::new(&d);
        let h = "a.example.com";
        assert!(c.needs_issue(h, SystemTime::now()), "missing");
        let (chain, key) = test_pem(h);
        c.store(h, &chain, &key).unwrap();
        let v = c.validity(h).unwrap();
        assert_eq!(v.not_after - v.not_before, 90 * 86_400);
        assert!(!c.needs_issue(h, days_left(v, 45)));
        assert!(c.needs_issue(h, days_left(v, 20)));
        assert!(c.needs_issue(h, days_left(v, -1)));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_unreadable_chain_is_issued_again() {
        let d = scratch_dir("certsbad");
        let c = CertDir::new(&d);
        c.store("a.example.com", "CHAIN", "KEY").unwrap();
        assert!(c.validity("a.example.com").is_none());
        assert!(c.needs_issue("a.example.com", SystemTime::now()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_host_that_left_the_config_loses_its_directory_and_the_others_stay() {
        let d = scratch_dir("certsgc");
        let c = CertDir::new(&d);
        for h in ["live.example.com", "gone.example.com"] {
            let (chain, key) = test_pem(h);
            c.store(h, &chain, &key).unwrap();
        }
        std::fs::write(d.join("certs").join("stray.txt"), "x").unwrap();
        let removed = c.remove_unlisted(["LIVE.example.com"]);
        assert_eq!(removed, vec!["gone.example.com".to_owned()]);
        assert!(!d.join("certs").join("gone.example.com").exists());
        assert!(c.validity("live.example.com").is_some());
        assert!(d.join("certs").join("stray.txt").exists());
        assert!(c.remove_unlisted(["live.example.com"]).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_key_is_mode_600() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch_dir("certmode");
        let c = CertDir::new(&d);
        c.store("a.example.com", "CHAIN", "KEY").unwrap();
        let mode = c
            .key_file("a.example.com")
            .unwrap()
            .metadata()
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
