//! `BackupHost` over SSH: the dump streams out of the server, and a restore drill streams
//! the decrypted backup into a throwaway container that is always removed afterwards.

use std::time::Duration;

use qalaa_core::backup::host::{BackupHost, DrillReport, HostError};
use qalaa_core::backup::spec::{DrillSpec, DumpSpec, Kind, RestoreSpec};
use qalaa_core::runtime::RuntimeError;
use tokio::sync::mpsc;

use crate::backupcmd;
use crate::{SHORT, SshDocker, tail};

/// A dump of a large database or volume can run for hours.
const DUMP_LIMIT: Duration = Duration::from_secs(6 * 3600);
const RESTORE_LIMIT: Duration = Duration::from_secs(6 * 3600);
/// Starting the helper container may pull an image first.
const START_LIMIT: Duration = Duration::from_secs(15 * 60);
const WAIT_LIMIT: Duration = Duration::from_secs(8 * 60);

fn refused(e: RuntimeError) -> HostError {
    HostError::failed(e.to_string())
}

fn is_timeout(e: &RuntimeError) -> bool {
    matches!(e, RuntimeError::Command(m) if m == "timed out")
}

fn from_runtime(e: RuntimeError) -> HostError {
    if is_timeout(&e) {
        HostError::timeout("the step ran past its time limit")
    } else {
        HostError::failed(e.to_string())
    }
}

impl SshDocker {
    /// A command that must exit 0.
    async fn drill_step(
        &self,
        script: &str,
        limit: Duration,
        what: &str,
    ) -> Result<String, HostError> {
        let out = self
            .exec_stream(script, None, None, limit)
            .await
            .map_err(from_runtime)?;
        match out.code {
            Some(0) => Ok(out.stdout),
            Some(c) => Err(HostError::failed(format!(
                "{what} failed (exit {c}): {}",
                tail(&out.stderr, 300)
            ))),
            None => Err(HostError::failed(format!("{what} gave no exit status"))),
        }
    }

    async fn drill_database(
        &self,
        spec: &DrillSpec,
        input: mpsc::Receiver<Vec<u8>>,
    ) -> Result<DrillReport, HostError> {
        let start = backupcmd::drill_start(spec).map_err(refused)?;
        let wait = backupcmd::drill_wait(spec).map_err(refused)?;
        let restore = backupcmd::drill_restore(spec).map_err(refused)?;
        let count = backupcmd::drill_count(spec).map_err(refused)?;
        let cleanup = backupcmd::drill_cleanup(spec).map_err(refused)?;

        let result = async {
            self.drill_step(&start, START_LIMIT, "starting the database")
                .await?;
            self.drill_step(&wait, WAIT_LIMIT, "waiting for the database")
                .await?;
            let out = self
                .exec_stream(&restore, Some(input), None, RESTORE_LIMIT)
                .await
                .map_err(from_runtime)?;
            match out.code {
                Some(0) => {}
                Some(c) => {
                    return Err(HostError::failed(format!(
                        "loading the dump exit {c}: {}",
                        tail(&out.stderr, 300)
                    )));
                }
                None => return Err(HostError::failed("loading the dump gave no exit status")),
            }
            let n = self.drill_step(&count, SHORT, "counting rows").await?;
            n.trim()
                .parse::<i64>()
                .map(|rows| DrillReport { rows })
                .map_err(|_| HostError::failed("the row count was not a number"))
        }
        .await;

        // Always. A copy left behind fails a passing drill; an earlier error is kept.
        let left = match self.exec_stream(&cleanup, None, None, SHORT).await {
            Ok(out) if out.code == Some(0) => return result,
            Ok(out) => tail(&out.stderr, 300),
            Err(e) => e.to_string(),
        };
        let msg = format!("could not remove the drill container: {left}");
        tracing::warn!("{msg}");
        result.and(Err(HostError::failed(msg)))
    }

    async fn drill_volume(&self, input: mpsc::Receiver<Vec<u8>>) -> Result<DrillReport, HostError> {
        let out = self
            .exec_stream(&backupcmd::volume_list(), Some(input), None, RESTORE_LIMIT)
            .await
            .map_err(from_runtime)?;
        match out.code {
            // The listing is capped, so a huge volume reports "at least" this many.
            Some(0) => Ok(DrillReport {
                rows: out
                    .stdout
                    .lines()
                    .filter(|l| !matches!(l.trim(), "" | "." | "./"))
                    .count() as i64,
            }),
            Some(c) => Err(HostError::failed(format!(
                "reading the archive failed (exit {c}): {}",
                tail(&out.stderr, 300)
            ))),
            None => Err(HostError::failed("tar gave no exit status")),
        }
    }
}

impl BackupHost for SshDocker {
    async fn dump(&self, spec: &DumpSpec, out: mpsc::Sender<Vec<u8>>) -> Result<(), HostError> {
        let script = backupcmd::dump(spec).map_err(refused)?;
        let r = self
            .exec_stream(&script, None, Some(out), DUMP_LIMIT)
            .await
            .map_err(from_runtime)?;
        if r.sink_closed {
            return Err(HostError::failed("the receiver of the dump stopped"));
        }
        match r.code {
            Some(0) => Ok(()),
            Some(backupcmd::VOLUME_MISSING_EXIT) if spec.kind == Kind::Volume => {
                Err(HostError::volume_missing(tail(&r.stderr, 300)))
            }
            Some(c) => Err(HostError::failed(format!(
                "dump exit {c}: {}",
                tail(&r.stderr, 300)
            ))),
            None => Err(HostError::failed("the dump gave no exit status")),
        }
    }

    async fn drill(
        &self,
        spec: &DrillSpec,
        input: mpsc::Receiver<Vec<u8>>,
    ) -> Result<DrillReport, HostError> {
        match spec.kind {
            Kind::Postgres | Kind::Mysql => self.drill_database(spec, input).await,
            Kind::Volume => self.drill_volume(input).await,
        }
    }

    async fn restore(
        &self,
        spec: &RestoreSpec,
        input: mpsc::Receiver<Vec<u8>>,
    ) -> Result<(), HostError> {
        let script = backupcmd::restore(spec).map_err(refused)?;
        let out = self
            .exec_stream(&script, Some(input), None, RESTORE_LIMIT)
            .await
            .map_err(from_runtime)?;
        match out.code {
            Some(0) => Ok(()),
            Some(backupcmd::VOLUME_MISSING_EXIT) if spec.kind == Kind::Volume => {
                Err(HostError::volume_missing(tail(&out.stderr, 300)))
            }
            Some(c) => Err(HostError::failed(format!(
                "restore exit {c}: {}",
                tail(&out.stderr, 300)
            ))),
            None => Err(HostError::failed("the restore gave no exit status")),
        }
    }
}
