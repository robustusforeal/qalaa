//! The active routes and their hot reload. A new file replaces the active config only if
//! it parses and validates as a whole; otherwise the old config keeps serving.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use crate::files::write_atomic;
use qalaa_core::digest::sha256_hex;
use qalaa_core::proxy::config::{MAX_FILE_BYTES, Route, RouteConfig, Upstream};

pub struct Active {
    pub config: RouteConfig,
    pub sha256: String,
    by_host: HashMap<String, Route>,
}

impl Active {
    fn new(config: RouteConfig, sha256: String) -> Self {
        let by_host = config
            .routes
            .iter()
            .map(|r| (r.host.as_str().to_owned(), r.clone()))
            .collect();
        Self {
            config,
            sha256,
            by_host,
        }
    }

    /// `host` is the normalized request host, see `normalize_host`.
    pub fn route(&self, host: &str) -> Option<&Route> {
        self.by_host.get(host)
    }

    pub fn lookup(&self, host: &str) -> Option<&Upstream> {
        self.route(host).map(|r| &r.upstream)
    }

    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.by_host.keys().map(String::as_str)
    }

    /// Version 0 means "no config loaded yet"; real files start at 1.
    pub fn version(&self) -> u64 {
        self.config.version
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reload {
    Unchanged,
    Swapped {
        version: u64,
    },
    /// The file is unusable and the previous config stays active.
    Rejected(String),
    /// There is no file (yet). The previous config stays active.
    Missing,
}

pub struct RouteStore {
    current: RwLock<Arc<Active>>,
}

impl Default for RouteStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteStore {
    pub fn new() -> Self {
        let empty = RouteConfig {
            version: 0,
            routes: Vec::new(),
        };
        Self {
            current: RwLock::new(Arc::new(Active::new(empty, String::new()))),
        }
    }

    pub fn current(&self) -> Arc<Active> {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Writes the hash of the active route file, which the panel reads to know that this
    /// proxy serves what it wrote. Nothing is written before a file was loaded.
    pub fn acknowledge(&self, path: &Path) {
        let active = self.current();
        if active.sha256.is_empty() {
            return;
        }
        if let Err(e) = write_atomic(path, active.sha256.as_bytes(), false) {
            tracing::error!("loaded routes not acknowledged: {e}");
        }
    }

    /// Validates `text` and swaps it in only if valid.
    pub fn load_text(&self, text: &str) -> Reload {
        let sha = sha256_hex(text);
        if self.current().sha256 == sha {
            return Reload::Unchanged;
        }
        match RouteConfig::parse(text) {
            Ok(cfg) => {
                let version = cfg.version;
                let next = Arc::new(Active::new(cfg, sha));
                *self
                    .current
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
                Reload::Swapped { version }
            }
            Err(e) => Reload::Rejected(e.to_string()),
        }
    }

    pub fn reload(&self, path: &Path) -> Reload {
        match std::fs::metadata(path) {
            Ok(m) if m.len() > MAX_FILE_BYTES as u64 => {
                return Reload::Rejected("route file is too large".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Reload::Missing,
            Err(e) => return Reload::Rejected(format!("cannot stat route file: {e}")),
        }
        match std::fs::read_to_string(path) {
            Ok(text) => self.load_text(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Reload::Missing,
            Err(e) => Reload::Rejected(format!("cannot read route file: {e}")),
        }
    }
}

/// Lowercases the Host header and drops a port, so it matches a configured hostname.
pub fn normalize_host(raw: &str) -> String {
    let h = raw.trim().to_ascii_lowercase();
    match h.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            name.to_owned()
        }
        _ => h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(version: u64, host: &str, up: &str) -> String {
        format!(r#"{{"version":{version},"routes":[{{"host":"{host}","upstream":"{up}"}}]}}"#)
    }

    #[test]
    fn a_valid_file_is_swapped_in_and_looked_up() {
        let s = RouteStore::new();
        assert_eq!(s.current().version(), 0);
        assert_eq!(
            s.load_text(&file(2, "a.example.com", "web-1:8080")),
            Reload::Swapped { version: 2 }
        );
        let a = s.current();
        assert_eq!(a.lookup("a.example.com").unwrap().addr(), "web-1:8080");
        assert!(a.lookup("b.example.com").is_none());
    }

    #[test]
    fn an_invalid_file_keeps_the_old_config() {
        let s = RouteStore::new();
        s.load_text(&file(1, "a.example.com", "web-1:8080"));
        let dup = r#"{"version":2,"routes":[{"host":"a.example.com","upstream":"x:1"},{"host":"a.example.com","upstream":"y:1"}]}"#;
        for bad in [
            "",
            "{",
            dup,
            r#"{"version":0,"routes":[]}"#,
            r#"{"version":9,"routes":[{"host":"1.2.3.4","upstream":"x:1"}]}"#,
        ] {
            assert!(matches!(s.load_text(bad), Reload::Rejected(_)), "{bad}");
            assert_eq!(s.current().version(), 1, "old config must survive");
            assert!(s.current().lookup("a.example.com").is_some());
        }
    }

    #[test]
    fn the_same_content_is_not_swapped_again() {
        let s = RouteStore::new();
        let f = file(1, "a.example.com", "web-1:8080");
        s.load_text(&f);
        assert_eq!(s.load_text(&f), Reload::Unchanged);
    }

    #[test]
    fn reload_reads_the_file_and_survives_a_missing_or_broken_one() {
        let dir = std::env::temp_dir().join(format!("qalaa-routes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("routes.json");
        let s = RouteStore::new();
        assert_eq!(s.reload(&path), Reload::Missing);

        std::fs::write(&path, file(1, "a.example.com", "web-1:8080")).unwrap();
        assert_eq!(s.reload(&path), Reload::Swapped { version: 1 });
        std::fs::write(&path, file(2, "b.example.com", "web-2:80")).unwrap();
        assert_eq!(s.reload(&path), Reload::Swapped { version: 2 });
        assert!(s.current().lookup("a.example.com").is_none());

        std::fs::write(&path, "garbage").unwrap();
        assert!(matches!(s.reload(&path), Reload::Rejected(_)));
        assert_eq!(s.current().version(), 2);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(s.reload(&path), Reload::Missing);
        assert_eq!(s.current().version(), 2);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn only_a_loaded_file_is_acknowledged() {
        let dir = std::env::temp_dir().join(format!("qalaa-ack-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("loaded.sha256");
        let s = RouteStore::new();
        s.acknowledge(&path);
        assert!(!path.exists());

        let text = file(1, "a.example.com", "web-1:8080");
        s.load_text(&text);
        s.load_text("garbage");
        s.acknowledge(&path);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), sha256_hex(&text));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn host_header_is_lowercased_and_stripped_of_its_port() {
        assert_eq!(normalize_host("A.Example.com:443"), "a.example.com");
        assert_eq!(normalize_host(" a.example.com "), "a.example.com");
        assert_eq!(normalize_host("a.example.com"), "a.example.com");
        assert_eq!(normalize_host("[::1]:80"), "[::1]");
    }
}
