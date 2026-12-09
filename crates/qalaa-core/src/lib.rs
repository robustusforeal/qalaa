//! Qalaa core: domain types, audit log, secrets and the runtime trait.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod i18n;
pub mod role;
pub mod runtime;
pub mod secret;
pub mod server;

#[cfg(feature = "db")]
pub mod audit;
#[cfg(feature = "db")]
pub mod auth;
#[cfg(feature = "db")]
pub mod db;
#[cfg(feature = "db")]
pub mod store;
