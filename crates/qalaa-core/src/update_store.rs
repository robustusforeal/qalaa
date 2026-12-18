//! The one setting of the update check: whether pre-releases are offered.

use sqlx::PgPool;

pub async fn prereleases(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT prereleases FROM update_settings WHERE singleton")
        .fetch_one(pool)
        .await
}

pub async fn set_prereleases(pool: &PgPool, on: bool) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE update_settings SET prereleases = $1, updated_at = now() WHERE singleton")
        .bind(on)
        .execute(pool)
        .await?;
    Ok(())
}
