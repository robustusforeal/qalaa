//! An interactive shell in a container: `docker exec -it` on an SSH channel that has a
//! PTY. The caller feeds keys in and reads bytes out. Dropping the input sender ends the
//! session, which closes the channel and the connection.

use std::time::Duration;

use qalaa_core::runtime::RuntimeError;
use russh::ChannelMsg;
use tokio::sync::mpsc;

use crate::{SshDocker, cmd};

/// What the caller sends to the terminal.
#[derive(Debug)]
pub enum TtyIn {
    Data(Vec<u8>),
    Resize { cols: u32, rows: u32 },
}

/// The SSH layer's own limit for the connection. The panel enforces the real (shorter)
/// idle and total limits, so this only stops a connection nobody is watching any more.
const CONNECTION_LIMIT: Duration = Duration::from_secs(2 * 3600);

/// The size is kept to something a terminal can have.
pub fn clamp_size(cols: u32, rows: u32) -> (u32, u32) {
    (cols.clamp(20, 500), rows.clamp(5, 200))
}

impl SshDocker {
    /// Runs a shell in `container` until it exits, the output receiver goes away or the
    /// input sender is dropped. Returns the exit status if the shell reported one.
    pub async fn run_tty(
        &self,
        container: &str,
        size: (u32, u32),
        mut input: mpsc::Receiver<TtyIn>,
        output: mpsc::Sender<Vec<u8>>,
    ) -> Result<Option<u32>, RuntimeError> {
        let (cols, rows) = clamp_size(size.0, size.1);
        let script = cmd::exec_shell(container)?;
        let (session, mut channel) = self
            .open_with(&script, CONNECTION_LIMIT, Some((cols, rows)))
            .await?;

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
                inp = input.recv() => match inp {
                    Some(TtyIn::Data(d)) => {
                        if channel.data(&d[..]).await.is_err() {
                            break;
                        }
                    }
                    Some(TtyIn::Resize { cols, rows }) => {
                        let (c, r) = clamp_size(cols, rows);
                        let _ = channel.window_change(c, r, 0, 0).await;
                    }
                    None => {
                        let _ = channel.close().await;
                        break;
                    }
                },
            }
        }
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_terminal_size_is_clamped() {
        assert_eq!(clamp_size(0, 0), (20, 5));
        assert_eq!(clamp_size(80, 24), (80, 24));
        assert_eq!(clamp_size(100_000, 100_000), (500, 200));
    }
}
