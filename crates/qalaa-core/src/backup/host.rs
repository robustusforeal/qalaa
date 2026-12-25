//! What a managed server does for backups, as a trait the state machines can run on. The
//! SSH implementation is in `qalaa-ssh`. This file has no database or crypto dependency.

use std::future::Future;

use tokio::sync::mpsc;

use super::spec::{DrillSpec, DumpSpec, RestoreSpec};

/// A step on the server that did not finish well.
#[derive(Debug, Clone)]
pub struct HostError {
    pub timed_out: bool,
    /// The named Docker volume is not on the server, so nothing was read or written.
    pub volume_missing: bool,
    pub detail: String,
}

impl HostError {
    pub fn failed(detail: impl Into<String>) -> Self {
        Self {
            timed_out: false,
            volume_missing: false,
            detail: detail.into(),
        }
    }

    pub fn timeout(detail: impl Into<String>) -> Self {
        Self {
            timed_out: true,
            volume_missing: false,
            detail: detail.into(),
        }
    }
}

impl HostError {
    pub fn volume_missing(detail: impl Into<String>) -> Self {
        Self {
            volume_missing: true,
            ..Self::failed(detail)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrillReport {
    /// Rows counted in the configured table, user tables that exist, or archive
    /// entries, depending on the target kind.
    pub rows: i64,
}

pub trait BackupHost: Send + Sync {
    /// Runs the dump and sends its stdout to `out`. Returns `Ok` only if the dump
    /// command exited 0.
    fn dump(
        &self,
        spec: &DumpSpec,
        out: mpsc::Sender<Vec<u8>>,
    ) -> impl Future<Output = Result<(), HostError>> + Send;

    /// Restores `input` into a throwaway container, checks it and removes the container,
    /// whatever the outcome.
    fn drill(
        &self,
        spec: &DrillSpec,
        input: mpsc::Receiver<Vec<u8>>,
    ) -> impl Future<Output = Result<DrillReport, HostError>> + Send;

    /// Replaces the contents of the live database or volume with the backup in `input`.
    /// PostgreSQL is all or nothing. MySQL and volumes are not: a failure can leave them
    /// half written.
    fn restore(
        &self,
        spec: &RestoreSpec,
        input: mpsc::Receiver<Vec<u8>>,
    ) -> impl Future<Output = Result<(), HostError>> + Send;
}
