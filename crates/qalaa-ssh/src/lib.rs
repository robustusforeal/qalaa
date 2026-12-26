//! Docker over plain SSH, with host key pinning. No agent runs on the server.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

mod adopt;
mod backup;
mod backupcmd;
mod build;
mod buildcmd;
mod cmd;
mod dbcmd;
mod imagecmd;
mod keyload;
mod logs;
mod monitor;
mod opscmd;
mod panelkey;
mod pin;
mod scancmd;
mod stackcmd;
#[cfg(test)]
mod stall_tests;
mod target;
mod tty;
mod volcmd;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use qalaa_core::deploy::{ContainerSpec, HealthTarget};
use qalaa_core::runtime::{Health, Runtime, RuntimeError};
use russh::ChannelMsg;
use russh::client::{self, Handler};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};

pub use adopt::{InspectError, Inspected};
pub use cmd::{LOG_TAIL_DEFAULT, LOG_TAIL_MAX, parse_tail, valid_container};
pub use dbcmd::{DbRun, StartError};
pub use keyload::{KEY_NEEDS_PASSPHRASE, KEY_WRONG_PASSPHRASE};
pub use logs::LogText;
pub use monitor::{Discovered, METRICS_LIMIT_MAX};
pub use opscmd::{JobResult, REMOVE_CHUNK, StepResult};
pub use panelkey::{
    DEFAULT_PANEL_KEY, PanelKey, create_staged_key, discard_staged_key, ensure_panel_key,
    previous_path, staged_path, staged_public_line, switch_to_staged_key,
};
pub use pin::{HostKeyError, verify_pin};
pub use stackcmd::{ReadyWait, ServiceState, StackError, StackUp, wait_ready};
pub use target::is_forbidden_target;
pub use tty::TtyIn;

/// Where to connect and which host key to expect (`SHA256:...`).
#[derive(Debug, Clone)]
pub struct SshTarget {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pinned_fingerprint: String,
}

/// The text of the error a server gives when it does not accept the key. Callers compare
/// against it to tell a refused key from an unreachable host.
pub const AUTH_REJECTED: &str = "authentication rejected";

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

fn fingerprint_of(key: &PublicKeyOrCertificate) -> Result<String, HostKeyError> {
    match key {
        PublicKeyOrCertificate::PublicKey { key, .. } => {
            Ok(key.fingerprint(russh::keys::HashAlg::Sha256).to_string())
        }
        // Certificates are not accepted: pinning is by raw key fingerprint only.
        PublicKeyOrCertificate::Certificate(_) => Err(HostKeyError::Unsupported),
    }
}

impl Handler for PinnedHandler {
    type Error = HandlerError;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        verify_pin(&self.pinned, &fingerprint_of(key)?)?;
        Ok(true)
    }
}

/// Records the offered host key and then refuses the connection, so nothing is
/// authenticated or sent. Used once, when the operator adds a server.
struct ProbeHandler {
    seen: Arc<std::sync::Mutex<Option<String>>>,
}

impl Handler for ProbeHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if let Ok(fp) = fingerprint_of(key) {
            *self
                .seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(fp);
        }
        Ok(false)
    }
}

/// Connects once without trusting anything and returns the host key fingerprint
/// (`SHA256:...`) for the operator to confirm and pin.
pub async fn fetch_host_key_fingerprint(host: &str, port: u16) -> Result<String, RuntimeError> {
    qalaa_core::egress::check().map_err(|m| RuntimeError::Connection(m.into()))?;
    let addr = target::resolve_checked(host, port).await?;
    let seen = Arc::new(std::sync::Mutex::new(None));
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(10)),
        ..Default::default()
    });
    let handler = ProbeHandler { seen: seen.clone() };
    let attempt = tokio::time::timeout(
        Duration::from_secs(10),
        client::connect(config, addr, handler),
    )
    .await;
    // The handler refuses the key on purpose, so an error is the normal outcome.
    let fp = seen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    match (fp, attempt) {
        (Some(fp), _) => Ok(fp),
        (None, Err(_)) => Err(RuntimeError::Connection("connection timed out".into())),
        (None, Ok(_)) => Err(RuntimeError::Connection("no host key offered".into())),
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

    /// Runs a command that must exit 0 and returns its trimmed stdout.
    async fn run(&self, command: &str) -> Result<String, RuntimeError> {
        self.run_with(command, None, SHORT).await
    }

    async fn run_with(
        &self,
        command: &str,
        stdin: Option<&[u8]>,
        limit: Duration,
    ) -> Result<String, RuntimeError> {
        let out = self.exec(command, stdin, limit).await?;
        match out.code {
            Some(0) => Ok(out.stdout.trim().to_owned()),
            Some(code) => Err(RuntimeError::Command(format!(
                "exit status {code}: {}",
                tail(&out.stderr, 300)
            ))),
            None => Err(RuntimeError::Command("no exit status".into())),
        }
    }

    /// Runs one command on a fresh pinned connection. `limit` caps the whole call.
    async fn exec(
        &self,
        command: &str,
        stdin: Option<&[u8]>,
        limit: Duration,
    ) -> Result<ExecOut, RuntimeError> {
        tokio::time::timeout(limit, self.exec_inner(command, stdin, limit))
            .await
            .map_err(|_| RuntimeError::Command("timed out".into()))?
    }

    /// Connects, authenticates and starts `command` on a fresh channel.
    async fn open(
        &self,
        command: &str,
        limit: Duration,
    ) -> Result<(client::Handle<PinnedHandler>, russh::Channel<client::Msg>), RuntimeError> {
        self.open_with(command, limit, None).await
    }

    /// Like `open`, and with a PTY of `(columns, rows)` when one is given.
    async fn open_with(
        &self,
        command: &str,
        limit: Duration,
        pty: Option<(u32, u32)>,
    ) -> Result<(client::Handle<PinnedHandler>, russh::Channel<client::Msg>), RuntimeError> {
        // The one place every command, log stream and terminal dials from.
        qalaa_core::egress::check().map_err(|m| RuntimeError::Connection(m.into()))?;
        let key = keyload::load_private_key(&self.keys)?;

        // The keepalive ends a session whose server went silent; without it a dropped
        // network holds a dump or restore until its whole limit.
        let config = Arc::new(client::Config {
            inactivity_timeout: Some(limit),
            keepalive_interval: Some(KEEPALIVE),
            keepalive_max: KEEPALIVE_MISSES,
            ..Default::default()
        });
        let handler = PinnedHandler {
            pinned: self.target.pinned_fingerprint.clone(),
        };
        tokio::time::timeout(CONNECT, self.start(config, handler, key, command, pty))
            .await
            .map_err(|_| RuntimeError::Connection("connection timed out".into()))?
    }

    async fn start(
        &self,
        config: Arc<client::Config>,
        handler: PinnedHandler,
        key: russh::keys::PrivateKey,
        command: &str,
        pty: Option<(u32, u32)>,
    ) -> Result<(client::Handle<PinnedHandler>, russh::Channel<client::Msg>), RuntimeError> {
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
            return Err(RuntimeError::Connection(AUTH_REJECTED.into()));
        }

        let channel = session
            .channel_open_session()
            .await
            .map_err(|e| RuntimeError::Connection(e.to_string()))?;
        if let Some((cols, rows)) = pty {
            channel
                .request_pty(false, "xterm-256color", cols, rows, 0, 0, &[])
                .await
                .map_err(|e| RuntimeError::Command(e.to_string()))?;
        }
        channel
            .exec(true, command)
            .await
            .map_err(|e| RuntimeError::Command(e.to_string()))?;
        Ok((session, channel))
    }

    async fn exec_inner(
        &self,
        command: &str,
        stdin: Option<&[u8]>,
        limit: Duration,
    ) -> Result<ExecOut, RuntimeError> {
        let (session, mut channel) = self.open(command, limit).await?;

        if let Some(bytes) = stdin {
            channel
                .data(bytes)
                .await
                .map_err(|e| RuntimeError::Command(e.to_string()))?;
            channel
                .eof()
                .await
                .map_err(|e| RuntimeError::Command(e.to_string()))?;
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut code = None;
        let mut whole = true;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => whole &= keep(&mut out, &data, EXEC_KEEP),
                // stderr is only ever shown, so it may be cut short.
                ChannelMsg::ExtendedData { data, .. } => {
                    keep(&mut err, &data, EXEC_KEEP);
                }
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                _ => {}
            }
        }
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;

        // Callers read stdout as the whole answer (a scan report, a file): never a part of it.
        if !whole {
            return Err(RuntimeError::Command("command output too large".into()));
        }

        Ok(ExecOut {
            code,
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
        })
    }

    /// Runs one command with its stdin and stdout streamed instead of held in memory:
    /// chunks from `input` go to the command, chunks of its stdout go to `sink`. Without
    /// a sink the stdout is kept (capped) in the result. `limit` caps the whole call.
    pub(crate) async fn exec_stream(
        &self,
        command: &str,
        input: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
        sink: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
        limit: Duration,
    ) -> Result<StreamOut, RuntimeError> {
        tokio::time::timeout(limit, self.stream_inner(command, input, sink, limit))
            .await
            .map_err(|_| RuntimeError::Command("timed out".into()))?
    }

    async fn stream_inner(
        &self,
        command: &str,
        input: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
        sink: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
        limit: Duration,
    ) -> Result<StreamOut, RuntimeError> {
        let (session, mut channel) = self.open(command, limit).await?;

        // shortcut: all input is sent before any output is read, which is fine for a
        // restore (it prints almost nothing); move to a select loop if a command ever
        // answers while it is still being fed.
        if let Some(mut rx) = input {
            while let Some(chunk) = rx.recv().await {
                if channel.data(&chunk[..]).await.is_err() {
                    // The command ended early. Its exit status and stderr say why.
                    break;
                }
            }
            let _ = channel.eof().await;
        }

        let mut kept = Vec::new();
        let mut err = Vec::new();
        let mut code = None;
        let mut sink_closed = false;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => match &sink {
                    Some(tx) => {
                        if tx.send(data.to_vec()).await.is_err() {
                            sink_closed = true;
                            break;
                        }
                    }
                    None => {
                        if kept.len() < STREAM_KEEP {
                            kept.extend_from_slice(&data);
                        }
                    }
                },
                ChannelMsg::ExtendedData { data, .. } => {
                    if err.len() < STREAM_KEEP {
                        err.extend_from_slice(&data);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                _ => {}
            }
        }
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        Ok(StreamOut {
            code,
            stdout: String::from_utf8_lossy(&kept).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
            sink_closed,
        })
    }
    /// Like `run_with` but a non-zero exit is an answer, not an error.
    async fn run_code(&self, command: &str, limit: Duration) -> Result<ExecOut, RuntimeError> {
        self.exec(command, None, limit).await
    }
}

/// What a streamed command left behind. Output that went to a sink is not kept.
struct StreamOut {
    code: Option<u32>,
    stdout: String,
    stderr: String,
    /// The receiver of the stdout went away, so the command was cut off.
    sink_closed: bool,
}

/// How much of stdout, and of stderr, a command held in memory may keep. Far above any
/// real answer; it only stops a server from filling the panel's memory.
const EXEC_KEEP: usize = 16 * 1024 * 1024;

/// Appends what still fits under `max` and drops the rest. False when something was dropped.
fn keep(buf: &mut Vec<u8>, data: &[u8], max: usize) -> bool {
    let room = max.saturating_sub(buf.len());
    buf.extend_from_slice(&data[..data.len().min(room)]);
    data.len() <= room
}

/// How much stdout (without a sink) and stderr a streamed command may keep.
const STREAM_KEEP: usize = 64 * 1024;

struct ExecOut {
    code: Option<u32>,
    stdout: String,
    stderr: String,
}

/// Dialling, logging in and starting the command, whatever the command's own limit.
const CONNECT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });
/// A server silent this long is asked whether it is still there.
const KEEPALIVE: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 15_000 });
/// After this many unanswered questions the session is closed.
const KEEPALIVE_MISSES: usize = 3;
/// Short commands: version, stop, logs, one health probe.
const SHORT: Duration = Duration::from_secs(90);
/// An image pull prints nothing to a non-tty channel, so it needs a long limit.
const PULL: Duration = Duration::from_secs(15 * 60);

/// The last `n` characters, for error messages.
fn tail(s: &str, n: usize) -> String {
    let t = s.trim();
    let skip = t.chars().count().saturating_sub(n);
    t.chars().skip(skip).collect()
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

    async fn pull(&self, image: &str) -> Result<(), RuntimeError> {
        self.run_with(&cmd::pull(image)?, None, PULL)
            .await
            .map(drop)
    }

    async fn start(&self, spec: &ContainerSpec) -> Result<(), RuntimeError> {
        let s = cmd::start(spec)?;
        self.run_with(&s.script, Some(&s.stdin), SHORT)
            .await
            .map(drop)
    }

    async fn health(&self, container: &str, target: &HealthTarget) -> Result<Health, RuntimeError> {
        let out = self
            .run_code(&cmd::health(container, target)?, SHORT)
            .await?;
        Ok(match out.code {
            Some(0) => Health::Healthy,
            Some(cmd::EXIT_GONE) => Health::Gone,
            Some(cmd::EXIT_BAD_STATUS) => {
                // Only the three digits curl printed, never anything the app sent.
                let code: String = out
                    .stdout
                    .chars()
                    .filter(char::is_ascii_digit)
                    .take(3)
                    .collect();
                Health::NotReady(format!("status {code} is not accepted"))
            }
            Some(c) => Health::NotReady(format!("exit {c}: {}", tail(&out.stderr, 200))),
            None => Health::NotReady("no exit status".into()),
        })
    }

    async fn logs(&self, container: &str, tail_lines: u32) -> Result<String, RuntimeError> {
        // docker logs replays the container's stderr on stderr, so keep both.
        let out = self
            .run_code(&cmd::logs(container, tail_lines)?, SHORT)
            .await?;
        match out.code {
            Some(0) => Ok(format!("{}{}", out.stdout, out.stderr)),
            c => Err(RuntimeError::Command(format!(
                "exit status {c:?}: {}",
                tail(&out.stderr, 300)
            ))),
        }
    }

    async fn stop(&self, container: &str) -> Result<(), RuntimeError> {
        self.run_with(&cmd::stop(container)?, None, SHORT)
            .await
            .map(drop)
    }

    async fn scan(&self, image: &str, scanner: &str) -> Result<String, RuntimeError> {
        self.scan_image(image, scanner).await
    }

    async fn restart(&self, container: &str) -> Result<(), RuntimeError> {
        self.run_with(&cmd::restart(container)?, None, SHORT)
            .await
            .map(drop)
    }

    async fn remove(&self, container: &str) -> Result<(), RuntimeError> {
        self.run_with(&cmd::remove(container)?, None, SHORT)
            .await
            .map(drop)
    }

    async fn write_file(&self, rel_path: &str, content: &[u8]) -> Result<(), RuntimeError> {
        let w = cmd::write_file(rel_path, content)?;
        self.run_with(&w.script, Some(&w.stdin), SHORT)
            .await
            .map(drop)
    }

    async fn read_file(&self, rel_path: &str) -> Result<Option<String>, RuntimeError> {
        let out = self.run_code(&cmd::read_file(rel_path)?, SHORT).await?;
        match out.code {
            // Not trimmed: the drift check compares exact bytes.
            Some(0) => Ok(Some(out.stdout)),
            Some(cmd::EXIT_MISSING) => Ok(None),
            c => Err(RuntimeError::Command(format!(
                "exit status {c:?}: {}",
                tail(&out.stderr, 300)
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::private::Ed25519Keypair;

    fn offered(seed: u8) -> PublicKeyOrCertificate {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]));
        PublicKeyOrCertificate::PublicKey {
            key: key.public_key().clone(),
            hash_alg: None,
        }
    }

    #[tokio::test]
    async fn host_key_mismatch_blocks_connect() {
        let pinned = fingerprint_of(&offered(1)).unwrap();
        let mut h = PinnedHandler { pinned };
        assert!(matches!(
            h.check_server_key(&offered(2)).await,
            Err(HandlerError::Host(HostKeyError::Mismatch { .. }))
        ));
        assert!(h.check_server_key(&offered(1)).await.unwrap());
    }

    #[tokio::test]
    async fn unpinned_target_blocks_connect() {
        let mut h = PinnedHandler {
            pinned: String::new(),
        };
        assert!(matches!(
            h.check_server_key(&offered(1)).await,
            Err(HandlerError::Host(HostKeyError::NotPinned))
        ));
    }
}

#[cfg(test)]
mod keep_tests {
    #[test]
    fn output_stops_at_the_cap() {
        let mut buf = Vec::new();
        assert!(super::keep(&mut buf, b"abcd", 6));
        assert!(!super::keep(&mut buf, b"efgh", 6));
        assert!(!super::keep(&mut buf, b"ij", 6));
        assert_eq!(buf, b"abcdef");
    }
}
