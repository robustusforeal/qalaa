//! The demo's sample data and its live generator. Used only when `QALAA_DEMO=1` or by the
//! `demo-seed` command. See docs/demo.md. The content (names, regions, states) is in
//! `content.rs`; the numbers come from `wave.rs`; nothing here opens a connection other
//! than the panel's own database.

pub mod canned;
pub mod content;
pub mod fleet;
pub mod seed;
pub mod tasks;
pub mod wave;
