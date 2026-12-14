//! The demo's background work: one sample per metric per minute, and a fresh seed every day
//! at 03:00 UTC. One loop does both, so a reseed never overlaps a write of samples. It opens
//! no connection other than the panel's own database.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sqlx::PgPool;
use uuid::Uuid;

use super::fleet::Fleet;
use super::seed;
use crate::auth::crypto::SecretBox;
use crate::monitor::store::insert_samples;

/// Which 03:00-to-03:00 period `now` falls in. A new number means a reseed is due.
pub fn reseed_slot(now: i64) -> i64 {
    (now - 3 * 3600).div_euclid(86_400)
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

async fn load_fleet(pool: &PgPool) -> Result<Fleet, sqlx::Error> {
    let servers: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, name FROM servers")
        .fetch_all(pool)
        .await?;
    let apps: Vec<(Uuid, String, Uuid)> = sqlx::query_as("SELECT id, name, server_id FROM apps")
        .fetch_all(pool)
        .await?;
    Ok(Fleet::new(&servers, &apps))
}

/// Writes the samples of this minute for every server and its apps.
pub async fn tick(pool: &PgPool, now: i64) -> Result<(), sqlx::Error> {
    for s in &load_fleet(pool).await?.servers {
        insert_samples(pool, s.id, &s.samples(now, false, now)).await?;
    }
    Ok(())
}

/// Runs until the process stops. Errors are logged and the loop goes on.
pub async fn run(pool: PgPool, vault: Arc<SecretBox>) {
    let mut slot = reseed_slot(unix_now());
    let mut every = tokio::time::interval(Duration::from_secs(60));
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        every.tick().await;
        let now = unix_now();
        if reseed_slot(now) != slot {
            slot = reseed_slot(now);
            match seed::seed(&pool, &vault, now).await {
                Ok(r) => tracing::info!("demo reseeded: {} servers, {} apps", r.servers, r.apps),
                Err(e) => tracing::error!("demo reseed failed: {e}"),
            }
            continue;
        }
        if let Err(e) = tick(&pool, now).await {
            tracing::error!("demo samples not written: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reseed_slot_turns_over_at_0300_utc() {
        let day = 1_800_000_000 - 1_800_000_000 % 86_400;
        assert_eq!(reseed_slot(day + 3 * 3600 - 1), reseed_slot(day - 1));
        assert_eq!(reseed_slot(day + 3 * 3600), reseed_slot(day - 1) + 1);
        assert_eq!(reseed_slot(day + 86_399), reseed_slot(day + 3 * 3600));
    }
}
