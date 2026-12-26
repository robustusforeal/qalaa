//! The route file the panel writes and the proxy reads, and the records behind it.

#[cfg(feature = "password")]
pub mod access;
#[cfg(feature = "db")]
pub mod apply;
#[cfg(feature = "db")]
pub mod cloudflare;
pub mod config;
/// The sealed DNS provider token and the records the panel created.
#[cfg(feature = "db")]
pub mod dns_store;
pub mod external;
#[cfg(feature = "db")]
pub mod store;
