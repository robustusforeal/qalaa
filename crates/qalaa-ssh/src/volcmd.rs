//! Commands for the named volumes of apps: delete one, and read the size of all. The volume
//! name is checked against the same allow-list as in `cmd::start` and quoted.

use std::collections::HashMap;

use qalaa_core::runtime::RuntimeError;
use qalaa_core::volumes::valid_docker_volume;

use crate::SshDocker;
use crate::cmd::quote;

/// Name and size of every volume Docker knows, tab separated, one per line.
/// `docker system df -v` is the only call that reports sizes without a root shell.
const SIZES: &str =
    "docker system df -v --format '{{range .Volumes}}{{.Name}}\t{{.Size}}\n{{end}}'";

pub fn volume_rm(volume: &str) -> Result<String, RuntimeError> {
    if !valid_docker_volume(volume) {
        return Err(RuntimeError::Command("refused unsafe volume name".into()));
    }
    Ok(format!("docker volume rm {}", quote(volume)))
}

/// Volume name to the size text Docker printed (for example `1.2MB`). Only `qalaa-` volumes
/// are kept and only a short plain size text: it is shown on a page.
pub fn parse_sizes(out: &str) -> HashMap<String, String> {
    out.lines()
        .filter_map(|l| {
            let (name, size) = l.split_once('\t')?;
            let size = size.trim();
            let plain = (1..=16).contains(&size.len())
                && size.chars().all(|c| c.is_ascii_alphanumeric() || c == '.');
            (valid_docker_volume(name) && plain).then(|| (name.to_owned(), size.to_owned()))
        })
        .collect()
}

impl SshDocker {
    /// Deletes one volume. The container using it must be gone first. A volume that does
    /// not exist is not an error.
    pub async fn volume_remove(&self, volume: &str) -> Result<(), RuntimeError> {
        match self.run(&volume_rm(volume)?).await {
            Err(e) if e.to_string().to_lowercase().contains("no such volume") => Ok(()),
            other => other.map(drop),
        }
    }

    /// The size of every volume on the server, by Docker name.
    pub async fn volume_sizes(&self) -> Result<HashMap<String, String>, RuntimeError> {
        Ok(parse_sizes(&self.run(SIZES).await?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_names_one_quoted_volume_and_refuses_others() {
        assert_eq!(
            volume_rm("qalaa-blog-data").unwrap(),
            "docker volume rm 'qalaa-blog-data'"
        );
        for bad in ["", "data", "qalaa-a;b", "qalaa-a b", "/etc", "-f"] {
            assert!(volume_rm(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn sizes_keep_only_our_volumes_with_a_plain_size() {
        let out = "qalaa-blog-data\t1.2MB\nother\t5GB\nqalaa-db-x-data\t0B\nqalaa-x\t<script>\nbroken line\n";
        let m = parse_sizes(out);
        assert_eq!(m.len(), 2);
        assert_eq!(m["qalaa-blog-data"], "1.2MB");
        assert_eq!(m["qalaa-db-x-data"], "0B");
    }
}
