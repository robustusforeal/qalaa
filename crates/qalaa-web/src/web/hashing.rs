//! Argon2 costs tens of milliseconds of CPU and about 19 MiB a call, so it runs off the
//! async workers, a few at a time.

use qalaa_core::auth::{AuthError, password};
use tokio::sync::Semaphore;

static SLOTS: Semaphore = Semaphore::const_new(4);

/// `None` only if the hashing thread failed.
async fn off_worker<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let slot = SLOTS.acquire().await.ok()?;
    // The slot goes with the thread: a request that is dropped does not free it early.
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        work()
    })
    .await
    .ok()
}

pub async fn hash(password: &str) -> Result<String, AuthError> {
    let password = password.to_owned();
    off_worker(move || password::hash(&password))
        .await
        .unwrap_or(Err(AuthError::Hash))
}

pub async fn verify(password: &str, phc: &str) -> bool {
    let (password, phc) = (password.to_owned(), phc.to_owned());
    off_worker(move || password::verify(&password, &phc))
        .await
        .unwrap_or(false)
}

/// Same cost as [`verify`], for a login that names an unknown user.
pub async fn verify_dummy(password: &str) {
    let password = password.to_owned();
    off_worker(move || password::verify_dummy(&password)).await;
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn hashes_and_verifies_off_the_worker() {
        let password = qalaa_core::auth::token::new_token().unwrap_or_default();
        let other = qalaa_core::auth::token::new_token().unwrap_or_default();
        let phc = super::hash(&password).await.unwrap_or_default();
        assert!(super::verify(&password, &phc).await);
        assert!(!super::verify(&other, &phc).await);
    }
}
