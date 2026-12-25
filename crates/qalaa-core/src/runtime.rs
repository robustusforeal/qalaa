//! The container runtime behind a trait. Docker over SSH is the only implementation
//! in v1; there is no Swarm support.

use std::future::Future;

use crate::deploy::{ContainerSpec, HealthTarget};

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("runtime connection failed: {0}")]
    Connection(String),
    #[error("host key rejected: {0}")]
    HostKey(String),
    #[error("runtime command failed: {0}")]
    Command(String),
}

/// One health probe result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    Healthy,
    /// Running but not answering yet. The reason is for the log only.
    NotReady(String),
    /// The container is not running any more.
    Gone,
}

pub trait Runtime: Send + Sync {
    /// Server version reported by the container engine.
    fn engine_version(&self) -> impl Future<Output = Result<String, RuntimeError>> + Send;

    /// Pulls `image`, which is always `repo@sha256:...`.
    fn pull(&self, image: &str) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Starts a detached container. Secrets in `spec.env` must not reach argv.
    fn start(&self, spec: &ContainerSpec) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// One probe. A failed probe is `NotReady`, not an error.
    fn health(
        &self,
        container: &str,
        target: &HealthTarget,
    ) -> impl Future<Output = Result<Health, RuntimeError>> + Send;

    /// The last `tail` lines of the container output.
    fn logs(
        &self,
        container: &str,
        tail: u32,
    ) -> impl Future<Output = Result<String, RuntimeError>> + Send;

    fn stop(&self, container: &str) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Scans a pulled image for known vulnerabilities on the server itself, with the
    /// pinned scanner image `scanner` (`repo@sha256:...`). Returns the scanner's tab
    /// separated output, read by `scan::parse_report`. The image never leaves the server.
    fn scan(
        &self,
        image: &str,
        scanner: &str,
    ) -> impl Future<Output = Result<String, RuntimeError>> + Send;

    /// Restarts a container in place: same container, same settings, new process.
    fn restart(&self, container: &str) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Removes a container, running or not. Volumes are never touched.
    fn remove(&self, container: &str) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Writes `content` to a path relative to the SSH user's home, through a temporary
    /// file and an atomic rename, so a reader sees the old or the new file, never half.
    fn write_file(
        &self,
        rel_path: &str,
        content: &[u8],
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// The exact content of a file relative to the SSH user's home, or `None` if it
    /// does not exist.
    fn read_file(
        &self,
        rel_path: &str,
    ) -> impl Future<Output = Result<Option<String>, RuntimeError>> + Send;
}
