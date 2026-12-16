//! Container logs over SSH: the last lines in one call, or a live follow that ends when
//! the receiver goes away or the time limit is reached. The log text is returned as it
//! is; it is untrusted and the caller must escape it.

use std::time::Duration;

use qalaa_core::runtime::RuntimeError;
use russh::ChannelMsg;
use tokio::sync::mpsc;

use crate::{SshDocker, cmd, tail};

/// The most log text one call keeps. The newest bytes win.
const KEEP: usize = 1024 * 1024;
const VIEW_LIMIT: Duration = Duration::from_secs(60);

/// Log text and whether older text was dropped to stay under `KEEP`.
pub struct LogText {
    pub text: String,
    pub truncated: bool,
}

impl SshDocker {
    /// The last `tail_lines` lines (timestamped, stdout and stderr together) of a container.
    pub async fn container_logs(
        &self,
        container: &str,
        tail_lines: u32,
    ) -> Result<LogText, RuntimeError> {
        let script = cmd::logs_view(container, tail_lines)?;
        tokio::time::timeout(VIEW_LIMIT, self.view_inner(&script))
            .await
            .map_err(|_| RuntimeError::Command("timed out".into()))?
    }

    /// The newest `tail_lines` lines of the last `since_secs` seconds of a container.
    pub async fn container_logs_since(
        &self,
        container: &str,
        since_secs: u32,
        tail_lines: u32,
    ) -> Result<LogText, RuntimeError> {
        let script = cmd::logs_since(container, since_secs, tail_lines)?;
        tokio::time::timeout(VIEW_LIMIT, self.view_inner(&script))
            .await
            .map_err(|_| RuntimeError::Command("timed out".into()))?
    }

    async fn view_inner(&self, script: &str) -> Result<LogText, RuntimeError> {
        let (session, mut channel) = self.open(script, VIEW_LIMIT).await?;
        let mut buf: Vec<u8> = Vec::new();
        let mut truncated = false;
        let mut code = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                    buf.extend_from_slice(&data);
                    if buf.len() > KEEP {
                        let cut = buf.len() - KEEP;
                        buf.drain(..cut);
                        truncated = true;
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                _ => {}
            }
        }
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        let mut text = String::from_utf8_lossy(&buf).into_owned();
        if code != Some(0) {
            return Err(RuntimeError::Command(format!(
                "exit status {code:?}: {}",
                tail(&text, 300)
            )));
        }
        if truncated {
            // The first line is probably cut in the middle.
            if let Some(i) = text.find('\n') {
                text.drain(..=i);
            }
        }
        Ok(LogText { text, truncated })
    }

    /// Streams new log output of `container` into `output` until `output` is dropped,
    /// the command ends or `limit` has passed. Returns the exit status if one was sent.
    pub async fn follow_logs(
        &self,
        container: &str,
        output: mpsc::Sender<Vec<u8>>,
        limit: Duration,
    ) -> Result<Option<u32>, RuntimeError> {
        let script = cmd::logs_follow(container)?;
        let (session, mut channel) = tokio::time::timeout(limit, self.open(&script, limit))
            .await
            .map_err(|_| RuntimeError::Command("timed out".into()))??;
        let deadline = tokio::time::sleep(limit);
        tokio::pin!(deadline);
        let mut code = None;
        loop {
            tokio::select! {
                msg = channel.wait() => match msg {
                    Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                        if output.send(data.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => code = Some(exit_status),
                    Some(ChannelMsg::Close) | None => break,
                    Some(_) => {}
                },
                () = output.closed() => break,
                () = &mut deadline => break,
            }
        }
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        Ok(code)
    }
}
