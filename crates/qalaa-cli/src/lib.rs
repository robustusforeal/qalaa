//! The `qalaa` command line tool: a thin client for the panel's `/api/v1`.
//!
//! The token is never printed and never part of an error message. It travels only in the
//! `Authorization` header, and is stored only by `qalaa login` in a file only its owner can read.

mod args;
mod client;
mod commands;
mod config;

pub use args::{Command, USAGE, parse};
pub use commands::run;
pub use config::{Config, Env, Store};

/// Every failure of the tool. `main` prints it and exits non-zero.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Wrong command line. Exit code 2.
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Config(String),
    #[error("cannot reach the server: {0}")]
    Network(String),
    #[error("the server refused the request ({status} {code}): {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },
    #[error("{0}")]
    Failed(String),
    /// The answer did not come from the API: a redirect, or a body that is not JSON.
    #[error("{}", not_api(.0))]
    NotApi(u16),
    /// A waited deployment ended as `failed`. `json` is the final answer, set only with
    /// `--json`: `main` prints it on stdout and still exits 1.
    #[error("the deployment failed ({code})")]
    DeploymentFailed { code: String, json: Option<String> },
}

fn not_api(status: &u16) -> String {
    if (300..400).contains(status) {
        format!(
            "the panel address answered with a redirect ({status}), which is not followed: \
             check QALAA_URL (https, host and path)"
        )
    } else {
        format!(
            "this does not look like the Qalaa API (status {status}): check QALAA_URL, and \
             whether a proxy in front of the panel is failing"
        )
    }
}

impl CliError {
    pub fn exit_code(&self) -> u8 {
        if matches!(self, Self::Usage(_)) { 2 } else { 1 }
    }
}
