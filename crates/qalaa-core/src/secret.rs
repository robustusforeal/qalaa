//! Secrets are read from the environment or from a file, never from argv, and are
//! never printed by `Debug` or `Display`.

use std::fmt;

#[derive(Clone)]
pub struct Secret(String);

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("secret {0} is not configured (set {0} or {0}_FILE)")]
    Missing(String),
    #[error("secret file for {0} could not be read")]
    Unreadable(String),
}

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    /// Reads `NAME`, or the file named by `NAME_FILE` (trailing newline trimmed).
    pub fn load(name: &str) -> Result<Self, SecretError> {
        if let Ok(v) = std::env::var(name) {
            return Ok(Secret(v));
        }
        let path = std::env::var(format!("{name}_FILE"))
            .map_err(|_| SecretError::Missing(name.to_owned()))?;
        let raw =
            std::fs::read_to_string(path).map_err(|_| SecretError::Unreadable(name.to_owned()))?;
        Ok(Secret(raw.trim_end_matches(['\n', '\r']).to_owned()))
    }

    /// The only way to see the value. Call sites are easy to grep for.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_and_display_hide_value() {
        let s = Secret::new("hunter2");
        assert!(!format!("{s:?}").contains("hunter2"));
        assert!(!format!("{s}").contains("hunter2"));
        assert_eq!(s.expose(), "hunter2");
    }

    #[test]
    fn missing_secret_is_an_error() {
        assert!(matches!(
            Secret::load("QALAA_TEST_SURELY_UNSET_SECRET"),
            Err(SecretError::Missing(_))
        ));
    }
}
