//! A server that stops answering must not hold a command until its whole limit.

use std::sync::Arc;
use std::time::{Duration, Instant};

use qalaa_core::runtime::RuntimeError;
use russh::keys::ssh_key::{LineEnding, private::Ed25519Keypair};
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use tokio::net::TcpListener;

use crate::{KeyFiles, SshDocker, SshTarget};

fn new_key() -> PrivateKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    PrivateKey::from(Ed25519Keypair::from_seed(&seed))
}

/// Accepts the login and the command, then never does anything again: the handler that
/// does not return keeps the server from reading even a keepalive.
struct Stalls;

impl server::Handler for Stalls {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        _: ChannelId,
        _: &[u8],
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        std::future::pending().await
    }
}

fn client(port: u16, pinned: String) -> (SshDocker, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("qalaa-stall-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("key");
    std::fs::write(
        &path,
        new_key().to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    let target = SshTarget {
        host: "127.0.0.1".into(),
        port,
        user: "root".into(),
        pinned_fingerprint: pinned,
    };
    let keys = KeyFiles {
        private_key: path,
        passphrase_file: None,
    };
    (SshDocker::new(target, keys), dir)
}

/// The command's own limit: far longer than the test is allowed to take.
const LIMIT: Duration = Duration::from_secs(600);

#[tokio::test]
async fn a_server_that_goes_silent_ends_the_command() {
    let host = new_key();
    let pinned = host.public_key().fingerprint(HashAlg::Sha256).to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let config = Arc::new(server::Config {
            keys: vec![host],
            inactivity_timeout: None,
            ..Default::default()
        });
        let (socket, _) = listener.accept().await.unwrap();
        let _running = server::run_stream(config, socket, Stalls)
            .await
            .unwrap()
            .await;
    });
    let (docker, dir) = client(port, pinned);

    let started = Instant::now();
    let out = docker.exec("sleep 1d", None, LIMIT).await;
    assert!(out.is_ok_and(|o| o.code.is_none()), "no exit status");
    assert!(started.elapsed() < Duration::from_secs(30));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_peer_that_never_speaks_times_out_while_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (docker, dir) = client(port, "SHA256:x".into());

    let started = Instant::now();
    let out = docker.exec("true", None, LIMIT).await;
    assert!(matches!(out, Err(RuntimeError::Connection(_))));
    assert!(started.elapsed() < Duration::from_secs(30));
    drop(listener);
    let _ = std::fs::remove_dir_all(dir);
}
