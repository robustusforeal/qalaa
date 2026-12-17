//! TLS with SNI: the certificate is chosen per handshake from the server name the client
//! asked for, and only for hosts that are in the active route config.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use pingora::listeners::TlsAccept;
use pingora::protocols::tls::TlsRef;
use pingora::tls::ext::{ssl_add_chain_cert, ssl_use_certificate, ssl_use_private_key};
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::ssl::NameType;
use pingora::tls::x509::X509;

use crate::certs::CertDir;
use crate::routes::{RouteStore, normalize_host};

struct Loaded {
    leaf: X509,
    chain: Vec<X509>,
    key: PKey<Private>,
}

fn load(dir: &CertDir, host: &str) -> Result<Loaded, String> {
    let chain_pem = std::fs::read(dir.chain_file(host).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let key_pem =
        std::fs::read(dir.key_file(host).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let mut certs = X509::stack_from_pem(&chain_pem).map_err(|e| e.to_string())?;
    if certs.is_empty() {
        return Err("empty certificate file".into());
    }
    let leaf = certs.remove(0);
    let key = PKey::private_key_from_pem(&key_pem).map_err(|e| e.to_string())?;
    Ok(Loaded {
        leaf,
        chain: certs,
        key,
    })
}

#[derive(Clone)]
pub struct SniCerts {
    dir: CertDir,
    store: Arc<RouteStore>,
    loaded: Arc<RwLock<HashMap<String, Arc<Loaded>>>>,
}

impl SniCerts {
    pub fn new(dir: CertDir, store: Arc<RouteStore>) -> Self {
        Self {
            dir,
            store,
            loaded: Arc::default(),
        }
    }

    /// (Re)loads one host's certificate from the volume. A broken file keeps the old one.
    /// A host that is no longer routed is not loaded (an order that finished after its host
    /// was removed must not bring the key back), and the route check runs under the same
    /// lock as the insert so `reload_all` cannot interleave between them.
    pub fn reload(&self, host: &str) {
        match load(&self.dir, host) {
            Ok(l) => {
                let mut loaded = self
                    .loaded
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if self.store.current().route(host).is_some() {
                    loaded.insert(host.to_owned(), Arc::new(l));
                } else {
                    loaded.remove(host);
                    tracing::info!("certificate for {host} not loaded: host is no longer routed");
                }
            }
            Err(e) => tracing::warn!("certificate for {host} not loaded: {e}"),
        }
    }

    /// Loads every active host and drops the loaded certificate of any host that left the
    /// config, so its key no longer stays in memory and its name no longer gets an answer.
    pub fn reload_all(&self) {
        let active = self.store.current();
        self.loaded
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|h, _| active.route(h).is_some());
        for h in active.hosts() {
            self.reload(h);
        }
    }

    fn get(&self, host: &str) -> Option<Arc<Loaded>> {
        self.loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(host)
            .cloned()
    }
}

#[async_trait]
impl TlsAccept for SniCerts {
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        let Some(name) = ssl.servername(NameType::HOST_NAME).map(normalize_host) else {
            return;
        };
        // A name that is not routed gets no certificate, so the handshake fails.
        if self.store.current().lookup(&name).is_none() {
            return;
        }
        let Some(c) = self.get(&name) else {
            return;
        };
        let set = ssl_use_certificate(ssl, &c.leaf)
            .and_then(|()| c.chain.iter().try_for_each(|x| ssl_add_chain_cert(ssl, x)))
            .and_then(|()| ssl_use_private_key(ssl, &c.key));
        if let Err(e) = set {
            tracing::error!("certificate for {name} could not be set: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::test_pem;
    use crate::files::scratch_dir;

    fn routes(version: u64, hosts: &[&str]) -> String {
        let r: Vec<String> = hosts
            .iter()
            .map(|h| format!(r#"{{"host":"{h}","upstream":"web:80"}}"#))
            .collect();
        format!(r#"{{"version":{version},"routes":[{}]}}"#, r.join(","))
    }

    #[test]
    fn a_removed_host_loses_its_directory_and_stops_being_served() {
        let d = scratch_dir("tlsgc");
        let dir = CertDir::new(&d);
        let store = Arc::new(RouteStore::new());
        let sni = SniCerts::new(dir.clone(), store.clone());
        for h in ["live.example.com", "gone.example.com"] {
            let (chain, key) = test_pem(h);
            dir.store(h, &chain, &key).unwrap();
        }
        store.load_text(&routes(1, &["live.example.com", "gone.example.com"]));
        sni.reload_all();
        assert!(sni.get("live.example.com").is_some() && sni.get("gone.example.com").is_some());

        store.load_text(&routes(2, &["live.example.com"]));
        sni.reload_all();
        let removed = dir.remove_unlisted(store.current().hosts());
        assert_eq!(removed, vec!["gone.example.com".to_owned()]);
        assert!(sni.get("gone.example.com").is_none());
        assert!(sni.get("live.example.com").is_some());
        assert!(
            dir.chain_file("gone.example.com")
                .is_ok_and(|p| !p.exists())
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_order_finishing_after_its_host_left_does_not_bring_the_key_back() {
        let d = scratch_dir("tlslate");
        let dir = CertDir::new(&d);
        let store = Arc::new(RouteStore::new());
        let sni = SniCerts::new(dir.clone(), store.clone());
        let (chain, key) = test_pem("late.example.com");
        dir.store("late.example.com", &chain, &key).unwrap();
        store.load_text(&routes(1, &["other.example.com"]));
        sni.reload("late.example.com");
        assert!(sni.get("late.example.com").is_none());
        store.load_text(&routes(2, &["late.example.com"]));
        sni.reload("late.example.com");
        assert!(sni.get("late.example.com").is_some());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
