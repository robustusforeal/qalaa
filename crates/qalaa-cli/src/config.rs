//! Where the panel address and the token come from, and how `login` saves them.

use crate::CliError;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const FILE: &str = "credentials.json";

/// The process environment, read once so tests never touch the real one.
#[derive(Debug, Default, Clone)]
pub struct Env {
    pub url: Option<String>,
    pub token: Option<String>,
    pub dir: Option<PathBuf>,
}

impl Env {
    pub fn from_process() -> Self {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Self {
            url: var("QALAA_URL"),
            token: var("QALAA_TOKEN"),
            dir: var("QALAA_CONFIG_DIR")
                .map(PathBuf::from)
                .or_else(default_dir),
        }
    }
}

fn default_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        // %APPDATA% is per user: its default ACL already excludes other accounts.
        std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("qalaa"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(|d| PathBuf::from(d).join("qalaa"))
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/qalaa")))
    }
}

/// A checked panel address (ending in `/api/v1`) and a token. Not `Debug`-printable with the token.
#[derive(Clone)]
pub struct Config {
    base: String,
    token: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("base", &self.base)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl Config {
    pub fn new(url: &str, token: String) -> Result<Self, CliError> {
        let bad = |m: &str| CliError::Config(m.to_string());
        let u = Url::parse(url.trim()).map_err(|_| bad("the panel address is not a valid URL"))?;
        if !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Err(bad(
                "the panel address must not hold credentials, a query or a fragment",
            ));
        }
        let loopback = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        match u.scheme() {
            "https" => {}
            // The token must not cross a network in clear text.
            "http" if loopback => {}
            _ => {
                return Err(bad(
                    "the panel address must be https (http only for localhost)",
                ));
            }
        }
        if u.host_str().is_none() {
            return Err(bad("the panel address has no host"));
        }
        // Printable ASCII only: it goes into a header.
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(bad(
                "the token is empty or holds characters that are not allowed",
            ));
        }
        let base = format!("{}/api/v1", u.as_str().trim_end_matches('/'));
        Ok(Self { base, token })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    /// The panel address without `/api/v1`.
    pub fn url(&self) -> &str {
        self.base.trim_end_matches("/api/v1")
    }
}

/// The address and token from the environment first, then from the file `login` wrote.
pub fn resolve(env: &Env) -> Result<Config, CliError> {
    let saved = match &env.dir {
        Some(dir) if env.url.is_none() || env.token.is_none() => load(dir)?,
        _ => None,
    };
    let url = env
        .url
        .clone()
        .or_else(|| saved.as_ref().map(|s| s.url.clone()))
        .ok_or_else(|| {
            CliError::Config("no panel address: set QALAA_URL or run `qalaa login`".into())
        })?;
    let token = env
        .token
        .clone()
        .or_else(|| saved.map(|s| s.token))
        .ok_or_else(|| CliError::Config("no token: set QALAA_TOKEN or run `qalaa login`".into()))?;
    Config::new(&url, token)
}

#[derive(Serialize, Deserialize)]
struct Saved {
    url: String,
    token: String,
}

fn load(dir: &Path) -> Result<Option<Saved>, CliError> {
    let path = dir.join(FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::Config(format!(
                "cannot read {}: {e}",
                path.display()
            )));
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)
            .map_err(|e| CliError::Config(format!("cannot read {}: {e}", path.display())))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(CliError::Config(format!(
                "{} can be read by other users: run `chmod 600` on it, or login again",
                path.display()
            )));
        }
    }
    serde_json::from_str(&text).map(Some).map_err(|_| {
        CliError::Config(format!(
            "{} is not valid: run `qalaa login` again",
            path.display()
        ))
    })
}

/// Saves the login with owner-only access: mode 0600 in a 0700 directory on Unix, the
/// per-user default ACL of the config directory on Windows. Returns the file path.
pub fn store(dir: &Path, cfg: &Config) -> Result<PathBuf, CliError> {
    let io = |e: std::io::Error| CliError::Config(format!("cannot save the login: {e}"));
    make_private_dir(dir).map_err(io)?;
    let path = dir.join(FILE);
    let tmp = dir.join(format!("{FILE}.{}.tmp", std::process::id()));
    let body = serde_json::to_vec(&Saved {
        url: cfg.url().to_string(),
        token: cfg.token().to_string(),
    })
    .map_err(|_| CliError::Config("cannot save the login".into()))?;
    let _ = std::fs::remove_file(&tmp);
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io(e)
    })?;
    Ok(path)
}

fn make_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}
