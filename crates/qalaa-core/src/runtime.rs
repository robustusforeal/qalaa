//! The container runtime behind a trait. Docker over SSH is the only implementation
//! in v1; there is no Swarm support.

use std::future::Future;

#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("runtime connection failed: {0}")]
    Connection(String),
    #[error("host key rejected: {0}")]
    HostKey(String),
    #[error("runtime command failed: {0}")]
    Command(String),
}

pub trait Runtime: Send + Sync {
    /// Server version reported by the container engine.
    fn engine_version(&self) -> impl Future<Output = Result<String, RuntimeError>> + Send;
}
