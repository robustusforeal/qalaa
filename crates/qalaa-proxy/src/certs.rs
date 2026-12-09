//! Where certificates and the ACME account live on the volume, and when a certificate
//! is due for renewal.
//!
//! ```text
//! <dir>/acme/account.json          account credentials (mode 600)
//! <dir>/certs/<host>/fullchain.pem certificate chain
//! <dir>/certs/<host>/privkey.pem   private key (mode 600)
//! ```

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use qalaa_core::proxy_config::Hostname;

use crate::files::write_atomic;

/// Let's Encrypt certificates last 90 days. Renewing at 60 leaves a month for retries.
pub const RENEW_AFTER: Duration = Duration::from_secs(60 * 24 * 3600);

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

    /// When the certificate was written, or `None` if there is none.
    pub fn issued_at(&self, host: &str) -> Option<SystemTime> {
        let chain = self.chain_file(host).ok()?;
        self.key_file(host).ok()?.metadata().ok()?;
        chain.metadata().ok()?.modified().ok()
    }

    pub fn needs_issue(&self, host: &str, now: SystemTime) -> bool {
        match self.issued_at(host) {
            None => true,
            Some(t) => now.duration_since(t).is_ok_and(|age| age >= RENEW_AFTER),
        }
    }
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

    #[test]
    fn a_missing_cert_needs_issuing_and_a_fresh_one_does_not() {
        let d = scratch_dir("certs");
        let c = CertDir::new(&d);
        let now = SystemTime::now();
        assert!(c.needs_issue("a.example.com", now));
        c.store("a.example.com", "CHAIN", "KEY").unwrap();
        assert!(!c.needs_issue("a.example.com", now));
        assert!(!c.needs_issue("a.example.com", now + RENEW_AFTER - Duration::from_secs(60)));
        assert!(c.needs_issue("a.example.com", now + RENEW_AFTER + Duration::from_secs(60)));
        assert_eq!(
            std::fs::read_to_string(c.chain_file("a.example.com").unwrap()).unwrap(),
            "CHAIN"
        );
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
