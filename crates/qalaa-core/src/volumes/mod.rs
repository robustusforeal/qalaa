//! Named volumes an app mounts. A volume has a short name and a path inside the container;
//! its Docker name is always `qalaa-<app>-<name>`. A host path or a bind mount cannot be
//! expressed here at all: only a name and an absolute container path are accepted, and the
//! SSH layer checks both again before they reach a shell. Errors are i18n keys.

#[cfg(feature = "db")]
pub mod store;

/// Every i18n key a validator or store check of the volumes can return. A test checks that
/// each one exists in both catalogs.
pub const ERROR_KEYS: &[&str] = &[
    "volumes.invalid.name",
    "volumes.invalid.path",
    "volumes.invalid.path_sensitive",
    "volumes.invalid.path_overlap",
    "volumes.conflict.taken",
    "volumes.conflict.limit",
];

/// Volumes one app may mount. A cap keeps a mistake from filling the page and the command.
pub const MAX_PER_APP: usize = 8;

/// Container paths no volume may cover: the roots of the kernel views, the devices, the
/// runtime state (where the Docker socket lives) and `/` itself.
const SENSITIVE_ROOTS: &[&str] = &["/proc", "/sys", "/dev", "/run", "/var/run"];

/// What a container mounts: the Docker volume name and the path inside the container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub volume: String,
    pub path: String,
}

/// Lowercase letters, digits and `-`, starting with a letter, at most 30 characters.
pub fn parse_volume_name(s: &str) -> Result<String, &'static str> {
    let ok = (1..=30).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        Ok(s.to_owned())
    } else {
        Err("volumes.invalid.name")
    }
}

/// The Docker name of the volume `name` of app `app`.
pub fn docker_name(app: &str, name: &str) -> String {
    format!("qalaa-{app}-{name}")
}

/// A name Docker accepts that we would ever build: what the SSH layer re-checks.
pub fn valid_docker_volume(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.starts_with("qalaa-")
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// An absolute path inside the container made of plain segments: no `..`, no `.`, no empty
/// segment, no trailing slash, nothing a shell or Docker would read as an option. Nothing
/// under the kernel views, the devices or the runtime state, and not `/`.
pub fn parse_mount_path(s: &str) -> Result<String, &'static str> {
    if s == "/" || SENSITIVE_ROOTS.iter().any(|r| covers(r, s)) {
        return Err("volumes.invalid.path_sensitive");
    }
    let body = s.strip_prefix('/');
    let ok = (2..=200).contains(&s.len())
        && body.is_some_and(|b| {
            b.split('/').all(|seg| {
                !seg.is_empty()
                    && seg != "."
                    && seg != ".."
                    && seg
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
            })
        });
    if ok {
        Ok(s.to_owned())
    } else {
        Err("volumes.invalid.path")
    }
}

/// True when `outer` is `inner` or a directory above it.
fn covers(outer: &str, inner: &str) -> bool {
    inner == outer
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Two mounts must not sit inside each other: the inner one would hide part of the outer.
pub fn paths_overlap(a: &str, b: &str) -> bool {
    covers(a, b) || covers(b, a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{AR_JSON, EN_JSON, parse};

    #[test]
    fn names_are_short_lowercase_words() {
        for ok in ["data", "wp-content", "a1", "x"] {
            assert_eq!(parse_volume_name(ok).as_deref(), Ok(ok));
        }
        let long = "a".repeat(31);
        for bad in [
            "",
            "Data",
            "1data",
            "-d",
            "da ta",
            "da_ta",
            "d/x",
            "d.x",
            "d;x",
            "ا",
            long.as_str(),
        ] {
            assert_eq!(parse_volume_name(bad), Err("volumes.invalid.name"), "{bad}");
        }
        assert_eq!(docker_name("blog", "data"), "qalaa-blog-data");
    }

    #[test]
    fn a_docker_name_is_ours_and_plain() {
        assert!(valid_docker_volume("qalaa-blog-data"));
        for bad in [
            "",
            "blog-data",
            "qalaa-Blog",
            "qalaa-a b",
            "qalaa-a;b",
            "/etc",
            "qalaa-a:b",
        ] {
            assert!(!valid_docker_volume(bad), "{bad}");
        }
    }

    #[test]
    fn a_mount_path_is_absolute_and_plain() {
        for ok in ["/data", "/var/lib/mysql", "/app/uploads.d", "/srv/a-b_c"] {
            assert_eq!(parse_mount_path(ok).as_deref(), Ok(ok));
        }
        let long = format!("/{}", "a".repeat(200));
        for bad in [
            "",
            "data",
            "./data",
            "/data/",
            "//data",
            "/a//b",
            "/a/./b",
            "/a/../b",
            "/..",
            "/a b",
            "/a:b",
            "/a,b",
            "/a;b",
            "/a$b",
            "/a\\b",
            "/a\nb",
            "/ا",
            "/a/",
            long.as_str(),
        ] {
            assert_eq!(
                parse_mount_path(bad),
                Err("volumes.invalid.path"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_root_and_the_runtime_views_are_refused_with_their_own_message() {
        for bad in [
            "/",
            "/proc",
            "/proc/1",
            "/sys",
            "/sys/fs/cgroup",
            "/dev",
            "/dev/shm",
            "/run",
            "/run/docker.sock",
            "/var/run",
            "/var/run/docker.sock",
        ] {
            assert_eq!(
                parse_mount_path(bad),
                Err("volumes.invalid.path_sensitive"),
                "{bad}"
            );
        }
        // A name that only starts like a sensitive root is fine.
        assert_eq!(parse_mount_path("/sysdata").as_deref(), Ok("/sysdata"));
        assert_eq!(
            parse_mount_path("/var/running").as_deref(),
            Ok("/var/running")
        );
    }

    #[test]
    fn nested_paths_overlap_and_siblings_do_not() {
        assert!(paths_overlap("/data", "/data"));
        assert!(paths_overlap("/data", "/data/sub"));
        assert!(paths_overlap("/data/sub", "/data"));
        assert!(!paths_overlap("/data", "/database"));
        assert!(!paths_overlap("/data/a", "/data/b"));
    }

    #[test]
    fn every_error_key_exists_in_both_catalogs() {
        let ar = parse(AR_JSON).unwrap();
        let en = parse(EN_JSON).unwrap();
        for k in ERROR_KEYS {
            assert!(ar.contains_key(*k) && en.contains_key(*k), "{k}");
        }
    }
}
