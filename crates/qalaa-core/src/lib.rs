//! Qalaa core: domain types, audit log, secrets and the runtime trait.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used))]

pub mod backup;
pub mod build;
pub mod build_flow;
pub mod deploy;
pub mod i18n;
pub mod proxy_config;
pub mod role;
pub mod runtime;
pub mod secret;
pub mod server;

#[cfg(feature = "db")]
pub mod app_env;
#[cfg(feature = "db")]
pub mod apps;
#[cfg(feature = "db")]
pub mod audit;
#[cfg(feature = "db")]
pub mod auth;
#[cfg(feature = "db")]
pub mod backups;
#[cfg(feature = "db")]
pub mod builds;
#[cfg(feature = "db")]
pub mod db;
#[cfg(feature = "db")]
pub mod deploy_flow;
#[cfg(feature = "db")]
pub mod hook;
#[cfg(feature = "db")]
pub mod proxy_apply;
#[cfg(feature = "db")]
pub mod proxy_store;
#[cfg(feature = "db")]
pub mod store;
