//! Scheduled backups, restore drills and the audit export. Nothing here reaches a server
//! or a store by itself: the host and the object store are traits, so the state machines
//! are tested on fakes. Only the parts that need no database or crypto are always built.

#[cfg(feature = "db")]
pub mod records;

#[cfg(feature = "runtime")]
pub mod host;
pub mod schedule;
pub mod spec;

#[cfg(feature = "db")]
pub mod chain;
#[cfg(feature = "db")]
pub mod job;
#[cfg(feature = "db")]
pub mod sigv4;
#[cfg(feature = "db")]
pub mod store;
#[cfg(feature = "db")]
pub mod stream;
