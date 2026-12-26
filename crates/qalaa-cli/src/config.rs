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
    let token = match (&env.token, saved) {
        (Some(t), _) => t.clone(),
        // A saved token goes only to the panel it was saved for: a stale or planted
        // QALAA_URL must not receive it.
        (None, Some(s)) if same_address(&url, &s.url) => token_of(s)?,
        (None, Some(_)) => {
            return Err(CliError::Config(
                "QALAA_URL is not the address of the saved login: set QALAA_TOKEN or run `qalaa login` for that address".into(),
            ));
        }
        (None, None) => {
            return Err(CliError::Config(
                "no token: set QALAA_TOKEN or run `qalaa login`".into(),
            ));
        }
    };
    Config::new(&url, token)
}

fn same_address(a: &str, b: &str) -> bool {
    let norm = |s: &str| Url::parse(s.trim()).map(|u| u.as_str().trim_end_matches('/').to_owned());
    matches!((norm(a), norm(b)), (Ok(a), Ok(b)) if a == b)
}

/// Where `login` keeps the token. The address always stays in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Store {
    #[default]
    File,
    Keychain,
}

impl Store {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "file" => Some(Self::File),
            "keychain" => Some(Self::Keychain),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Saved {
    url: String,
    /// Empty when the token is in the system keychain.
    #[serde(default)]
    token: String,
    #[serde(default)]
    keychain: bool,
    /// Name of the keychain entry (the panel address and the config directory).
    #[serde(default)]
    account: String,
}

impl Saved {
    fn account(&self) -> String {
        if self.account.is_empty() {
            self.url.clone()
        } else {
            self.account.clone()
        }
    }
}

fn token_of(s: Saved) -> Result<String, CliError> {
    if !s.keychain {
        return Ok(s.token);
    }
    keychain::get(&s.account()).map_err(|why| {
        CliError::Config(format!(
            "the token is in the system keychain but cannot be read ({why}): run `qalaa login` again"
        ))
    })
}

/// The system keychain, behind the optional `keychain` feature. Without the feature every
/// call says so, and `login` falls back to the file.
#[cfg(feature = "keychain")]
mod keychain {
    const SERVICE: &str = "qalaa";

    fn entry(url: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new(SERVICE, url).map_err(|e| e.to_string())
    }

    pub fn set(url: &str, token: &str) -> Result<(), String> {
        entry(url)?.set_password(token).map_err(|e| e.to_string())
    }

    pub fn get(url: &str) -> Result<String, String> {
        entry(url)?.get_password().map_err(|e| e.to_string())
    }

    /// A missing entry is already what was asked for.
    pub fn delete(url: &str) -> Result<(), String> {
        match entry(url)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(not(feature = "keychain"))]
mod keychain {
    const OFF: &str = "this build has no keychain support (build with --features keychain)";

    pub fn set(_url: &str, _token: &str) -> Result<(), String> {
        Err(OFF.into())
    }

    pub fn get(_url: &str) -> Result<String, String> {
        Err(OFF.into())
    }

    pub fn delete(_url: &str) -> Result<(), String> {
        Err(OFF.into())
    }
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

/// What `store` did.
#[derive(Debug)]
pub struct Stored {
    pub path: PathBuf,
    /// The token is in the system keychain, not in the file.
    pub in_keychain: bool,
    /// Things the user should know: a keychain that could not be used, an old entry left.
    pub notes: Vec<String>,
}

/// Saves the login with owner-only access: mode 0600 in a 0700 directory on Unix, the
/// per-user default ACL of the config directory on Windows. With `Store::Keychain` the token
/// goes to the system keychain and only the address to the file; when no keychain can be
/// used the token goes to the file and `notes` says why.
pub fn store(dir: &Path, cfg: &Config, want: Store) -> Result<Stored, CliError> {
    let io = |e: std::io::Error| CliError::Config(format!("cannot save the login: {e}"));
    make_private_dir(dir).map_err(io)?;
    let path = dir.join(FILE);
    let mut notes = Vec::new();
    let previous = read_saved(&path);
    // One entry per saved login: two config directories for the same panel never share one.
    let account = format!("{}|{}", cfg.url(), dir.display());
    // What the entry held before, so a failed save can put it back.
    let backup = if want == Store::Keychain {
        keychain::get(&account).ok()
    } else {
        None
    };
    let in_keychain = match want {
        Store::Keychain => match keychain::set(&account, cfg.token()) {
            Ok(()) => true,
            Err(why) => {
                notes.push(format!(
                    "the system keychain cannot be used ({why}): the token is saved in the file instead"
                ));
                false
            }
        },
        Store::File => false,
    };
    let tmp = dir.join(format!("{FILE}.{}.tmp", std::process::id()));
    let body = serde_json::to_vec(&Saved {
        url: cfg.url().to_string(),
        token: if in_keychain {
            String::new()
        } else {
            cfg.token().to_string()
        },
        keychain: in_keychain,
        account: if in_keychain {
            account.clone()
        } else {
            String::new()
        },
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
        // Put the entry back as it was: a failed save must not lose or change a saved login.
        let restored = !in_keychain
            || match &backup {
                Some(old) => keychain::set(&account, old),
                None => keychain::delete(&account),
            }
            .is_ok();
        if restored {
            io(e)
        } else {
            CliError::Config(format!(
                "cannot save the login: {e}; the keychain entry could not be put back"
            ))
        }
    })?;
    // Only now, with the new login saved, is the old token retired. It stays when the new
    // login uses the same entry.
    if let Some(p) = previous.filter(|p| p.keychain) {
        let old = p.account();
        if !(in_keychain && old == account)
            && let Err(why) = keychain::delete(&old)
        {
            notes.push(format!(
                "an old token may remain in the system keychain ({why})"
            ));
        }
    }
    Ok(Stored {
        path,
        in_keychain,
        notes,
    })
}

/// The saved login file, if there is a readable one. No permission check: this never
/// hands the token to anything.
fn read_saved(path: &Path) -> Option<Saved> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

/// `qalaa logout`: removes the token from the keychain (when that is where it is) and the
/// saved login file. Returns what to print.
pub fn forget(dir: &Path) -> Result<String, CliError> {
    let path = dir.join(FILE);
    let mut out = String::new();
    if let Some(s) = read_saved(&path).filter(|s| s.keychain) {
        keychain::delete(&s.account()).map_err(|why| {
            CliError::Config(format!(
                "the token could not be removed from the system keychain ({why}): the saved login was left in place"
            ))
        })?;
        out.push_str("Removed the token from the system keychain.\n");
    }
    match std::fs::remove_file(&path) {
        Ok(()) => out.push_str(&format!("Removed {}\n", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if out.is_empty() {
                out.push_str("No saved login.\n");
            }
        }
        Err(e) => {
            return Err(CliError::Config(format!(
                "cannot remove {}: {e}",
                path.display()
            )));
        }
    }
    Ok(out)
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
