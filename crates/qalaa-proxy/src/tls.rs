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
    pub fn reload(&self, host: &str) {
        match load(&self.dir, host) {
            Ok(l) => {
                self.loaded
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(host.to_owned(), Arc::new(l));
            }
            Err(e) => tracing::warn!("certificate for {host} not loaded: {e}"),
        }
    }

    pub fn reload_all(&self) {
        for h in self.store.current().hosts() {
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
