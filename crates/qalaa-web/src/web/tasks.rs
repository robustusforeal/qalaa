//! The panel's background tasks. Long-lived loops restart after a panic, one-off jobs are
//! counted so a stop can wait for them, and workers ask `stopping` before claiming work.

use std::future::Future;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How long a loop that panicked waits before it starts again.
const RESTART_AFTER: Duration = Duration::from_secs(5);

#[derive(Clone, Default)]
pub struct Tasks {
    jobs: watch::Sender<usize>,
    stopping: watch::Sender<bool>,
}

/// Counts one job until it ends, and names it if it ends by a panic.
struct Running {
    jobs: watch::Sender<usize>,
    name: &'static str,
}

impl Drop for Running {
    fn drop(&mut self) {
        if std::thread::panicking() {
            tracing::error!(task = self.name, "background task panicked");
        }
        self.jobs.send_modify(|n| *n -= 1);
    }
}

impl Tasks {
    /// A one-off job. A stop of the panel waits for it, up to a limit.
    pub fn job<F>(&self, name: &'static str, work: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.jobs.send_modify(|n| *n += 1);
        let running = Running {
            jobs: self.jobs.clone(),
            name,
        };
        tokio::spawn(async move {
            let _running = running;
            work.await
        })
    }

    /// A loop that lives as long as the panel. `start` is called again after a panic.
    pub fn worker<S, F>(&self, name: &'static str, start: S)
    where
        S: Fn() -> F + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let tasks = self.clone();
        tokio::spawn(async move {
            while let Err(e) = tokio::spawn(start()).await {
                if !e.is_panic() || tasks.stopping() {
                    break;
                }
                tracing::error!(task = name, "worker panicked, restarting: {e}");
                tokio::time::sleep(RESTART_AFTER).await;
            }
        });
    }

    /// From now on no worker claims new work.
    pub fn stop(&self) {
        self.stopping.send_replace(true);
    }

    pub fn stopping(&self) -> bool {
        *self.stopping.borrow()
    }

    /// Waits until no job is running, at most `limit`. False when some still were.
    pub async fn drain(&self, limit: Duration) -> bool {
        let mut jobs = self.jobs.subscribe();
        tokio::time::timeout(limit, jobs.wait_for(|n| *n == 0))
            .await
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test(start_paused = true)]
    async fn a_panicking_worker_is_started_again() {
        let tasks = Tasks::default();
        let starts = Arc::new(AtomicUsize::new(0));
        let (done, finished) = tokio::sync::oneshot::channel::<()>();
        let done = Arc::new(std::sync::Mutex::new(Some(done)));
        let count = starts.clone();
        tasks.worker("test", move || {
            let (count, done) = (count.clone(), done.clone());
            async move {
                assert!(
                    count.fetch_add(1, Ordering::SeqCst) > 0,
                    "first start panics"
                );
                if let Some(done) = done.lock().unwrap().take() {
                    let _ = done.send(());
                }
            }
        });
        finished.await.unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn drain_waits_for_jobs_up_to_the_limit() {
        let tasks = Tasks::default();
        tasks.job("short", tokio::time::sleep(Duration::from_secs(1)));
        tasks.job("panics", async { panic!("job") });
        assert!(tasks.drain(Duration::from_secs(2)).await);
        tasks.job("long", tokio::time::sleep(Duration::from_secs(60)));
        assert!(!tasks.drain(Duration::from_secs(2)).await);
    }
}
