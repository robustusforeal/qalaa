//! Docker over plain SSH, with host key pinning. No agent runs on the server.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

mod pin;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use qalaa_core::runtime::{Runtime, RuntimeError};
use russh::ChannelMsg;
use russh::client::{self, Handler};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};

pub use pin::{HostKeyError, verify_pin};

/// Where to connect and which host key to expect (`SHA256:...`).
#[derive(Debug, Clone)]
pub struct SshTarget {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pinned_fingerprint: String,
}

/// Private key location. The passphrase, if any, is read from a file, never argv.
#[derive(Debug, Clone)]
pub struct KeyFiles {
    pub private_key: std::path::PathBuf,
    pub passphrase_file: Option<std::path::PathBuf>,
}

struct PinnedHandler {
    pinned: String,
}

#[derive(Debug, thiserror::Error)]
pub enum HandlerError {
    #[error(transparent)]
    Host(#[from] HostKeyError),
    #[error(transparent)]
    Ssh(#[from] russh::Error),
}

impl Handler for PinnedHandler {
    type Error = HandlerError;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let actual = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(russh::keys::HashAlg::Sha256).to_string()
            }
            // Certificates are not accepted: pinning is by raw key fingerprint only.
            PublicKeyOrCertificate::Certificate(_) => return Err(HostKeyError::Unsupported.into()),
        };
        verify_pin(&self.pinned, &actual)?;
        Ok(true)
    }
}

pub struct SshDocker {
    target: SshTarget,
    keys: KeyFiles,
}

impl SshDocker {
    pub fn new(target: SshTarget, keys: KeyFiles) -> Self {
        Self { target, keys }
    }

    async fn run(&self, command: &str) -> Result<String, RuntimeError> {
        let passphrase = match &self.keys.passphrase_file {
            Some(p) => Some(read_trimmed(p)?),
            None => None,
        };
        let key = load_secret_key(&self.keys.private_key, passphrase.as_deref())
            .map_err(|e| RuntimeError::Connection(format!("private key: {e}")))?;

        let config = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(30)),
            ..Default::default()
        });
        let handler = PinnedHandler {
            pinned: self.target.pinned_fingerprint.clone(),
        };
        let addr = (self.target.host.as_str(), self.target.port);
        let mut session = client::connect(config, addr, handler)
            .await
            .map_err(map_handler_err)?;

        let auth = session
            .authenticate_publickey(
                self.target.user.clone(),
                PrivateKeyWithHashAlg::new(Arc::new(key), None),
            )
            .await
            .map_err(|e| RuntimeError::Connection(e.to_string()))?;
        if !auth.success() {
            return Err(RuntimeError::Connection("authentication rejected".into()));
        }

        let mut channel = session
            .channel_open_session()
            .await
            .map_err(|e| RuntimeError::Connection(e.to_string()))?;
        channel
            .exec(true, command)
            .await
            .map_err(|e| RuntimeError::Command(e.to_string()))?;

        let mut out = Vec::new();
        let mut exit = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => exit = Some(exit_status),
                _ => {}
            }
        }
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;

        match exit {
            Some(0) => Ok(String::from_utf8_lossy(&out).trim().to_owned()),
            Some(code) => Err(RuntimeError::Command(format!("exit status {code}"))),
            None => Err(RuntimeError::Command("no exit status".into())),
        }
    }
}

fn read_trimmed(path: &Path) -> Result<String, RuntimeError> {
    std::fs::read_to_string(path)
        .map(|s| s.trim_end_matches(['\n', '\r']).to_owned())
        .map_err(|_| RuntimeError::Connection("passphrase file unreadable".into()))
}

fn map_handler_err(e: HandlerError) -> RuntimeError {
    match e {
        HandlerError::Host(h) => RuntimeError::HostKey(h.to_string()),
        HandlerError::Ssh(s) => RuntimeError::Connection(s.to_string()),
    }
}

impl Runtime for SshDocker {
    async fn engine_version(&self) -> Result<String, RuntimeError> {
        self.run("docker version --format '{{.Server.Version}}'")
            .await
    }
}
