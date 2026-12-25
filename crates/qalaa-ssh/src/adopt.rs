//! Read only inspection of one running container, for adopting it as an app. Qalaa takes
//! the image repository, its registry digest, the exposed TCP ports and the mount
//! destinations. It never reads the container's environment. The output is parsed defensively: anything unexpected is an
//! error, nothing is invented.

use qalaa_core::deploy::{Digest, ImageRepo};
use qalaa_core::runtime::RuntimeError;

use crate::{SshDocker, cmd};

const MAX_OUTPUT: usize = 16 * 1024;
const MAX_LINES: usize = 128;

/// What adoption needs from a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspected {
    pub image_repo: String,
    pub digest: String,
    /// Exposed TCP ports, sorted and unique.
    pub ports: Vec<u16>,
    /// Paths inside the container where a volume or host directory is mounted. The first
    /// deploy starts a new container without them.
    pub mounts: Vec<String>,
}

impl Inspected {
    /// The port, when there is exactly one to choose from.
    pub fn single_port(&self) -> Option<u16> {
        match self.ports.as_slice() {
            [p] => Some(*p),
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InspectError {
    /// The image has no registry digest, for example because it was built on the server.
    #[error("the image has no repo digest")]
    NoDigest,
    #[error("unexpected inspect output")]
    Malformed,
    #[error(transparent)]
    Runtime(#[from] RuntimeError),
}

/// The repository part of an image reference: no tag and no digest.
fn repo_of(image: &str) -> &str {
    let image = image.split('@').next().unwrap_or(image);
    match image.rsplit_once('/') {
        Some((head, last)) => {
            let end = head.len() + 1 + last.find(':').unwrap_or(last.len());
            &image[..end]
        }
        None => image.split(':').next().unwrap_or(image),
    }
}

fn parse_ports(section: &str) -> Result<Vec<u16>, InspectError> {
    let mut ports = Vec::new();
    for line in section.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (num, proto) = line.split_once('/').ok_or(InspectError::Malformed)?;
        let port: u16 = num.parse().map_err(|_| InspectError::Malformed)?;
        if port == 0 || proto.is_empty() || !proto.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(InspectError::Malformed);
        }
        if proto == "tcp" {
            ports.push(port);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Parses the output of `cmd::inspect_adopt`. `image` is the image name shown by
/// `docker ps`; it only decides which repo digest wins when the image has several.
pub fn parse_inspect(out: &str, image: &str) -> Result<Inspected, InspectError> {
    if out.len() > MAX_OUTPUT
        || out.lines().count() > MAX_LINES
        || out
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\r')
    {
        return Err(InspectError::Malformed);
    }
    let (head, digests) = out.split_once("@@digests").ok_or(InspectError::Malformed)?;
    let (ports, mounts) = head.split_once("@@mounts").ok_or(InspectError::Malformed)?;
    let ports = ports
        .trim()
        .strip_prefix("@@ports")
        .ok_or(InspectError::Malformed)?;
    let ports = parse_ports(ports)?;
    let mut mounts: Vec<String> = mounts
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    if mounts.iter().any(|m| !m.starts_with('/')) {
        return Err(InspectError::Malformed);
    }
    mounts.sort();
    mounts.dedup();
    let wanted = repo_of(image);
    let candidates: Vec<(&str, &str)> = digests
        .lines()
        .map(str::trim)
        .filter_map(|l| l.split_once('@'))
        .filter(|(r, d)| ImageRepo::parse(r).is_ok() && Digest::parse(d).is_ok())
        .collect();
    let (repo, digest) = candidates
        .iter()
        .find(|(r, _)| *r == wanted)
        .or(candidates.first())
        .ok_or(InspectError::NoDigest)?;
    Ok(Inspected {
        image_repo: (*repo).to_owned(),
        digest: (*digest).to_owned(),
        ports,
        mounts,
    })
}

impl SshDocker {
    /// Reads image repo, digest, exposed ports and mounts of one container. Changes nothing.
    pub async fn inspect_for_adopt(
        &self,
        name: &str,
        image: &str,
    ) -> Result<Inspected, InspectError> {
        let script = cmd::inspect_adopt(name)?;
        parse_inspect(&self.run(&script).await?, image)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D1: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const D2: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn out(ports: &str, digests: &str) -> String {
        format!("@@ports\n{ports}\n@@mounts\n@@digests\n{digests}\n")
    }

    #[test]
    fn mount_destinations_are_read_and_a_relative_one_is_refused() {
        let o = |m: &str| format!("@@ports\n@@mounts\n{m}\n@@digests\nnginx@{D1}\n");
        let i = parse_inspect(&o("/var/lib/my data\n/data\n/data"), "nginx").unwrap();
        assert_eq!(i.mounts, ["/data", "/var/lib/my data"]);
        assert!(matches!(
            parse_inspect(&o("data"), "nginx"),
            Err(InspectError::Malformed)
        ));
    }

    #[test]
    fn a_valid_inspection_gives_repo_digest_and_the_single_port() {
        let o = out("8080/tcp", &format!("ghcr.io/acme/web@{D1}"));
        let i = parse_inspect(&o, "ghcr.io/acme/web:1.2").unwrap();
        assert_eq!(i.image_repo, "ghcr.io/acme/web");
        assert_eq!(i.digest, D1);
        assert_eq!(i.ports, vec![8080]);
        assert_eq!(i.single_port(), Some(8080));
    }

    #[test]
    fn udp_is_ignored_and_several_tcp_ports_are_not_obvious() {
        let o = out("53/udp\n9000/tcp\n80/tcp\n80/tcp", &format!("nginx@{D1}"));
        let i = parse_inspect(&o, "nginx").unwrap();
        assert_eq!(i.ports, vec![80, 9000]);
        assert_eq!(i.single_port(), None);
    }

    #[test]
    fn no_port_is_not_an_error_but_not_obvious() {
        let i = parse_inspect(&out("", &format!("nginx@{D1}")), "nginx:1").unwrap();
        assert!(i.ports.is_empty());
        assert_eq!(i.single_port(), None);
    }

    #[test]
    fn a_locally_built_image_has_no_digest() {
        let r = parse_inspect(&out("80/tcp", ""), "app:local");
        assert!(matches!(r, Err(InspectError::NoDigest)));
    }

    #[test]
    fn unusable_digests_are_skipped_not_invented() {
        let o = out("80/tcp", &format!("Bad/Repo@{D1}\nnginx@sha256:short"));
        assert!(matches!(
            parse_inspect(&o, "nginx"),
            Err(InspectError::NoDigest)
        ));
    }

    #[test]
    fn the_digest_of_the_shown_image_wins() {
        let o = out("80/tcp", &format!("other/web@{D2}\nacme/web@{D1}"));
        let i = parse_inspect(&o, "acme/web:latest").unwrap();
        assert_eq!((i.image_repo.as_str(), i.digest.as_str()), ("acme/web", D1));
        let first = parse_inspect(&o, "unrelated").unwrap();
        assert_eq!(first.digest, D2);
    }

    #[test]
    fn a_registry_port_is_not_taken_for_a_tag() {
        assert_eq!(repo_of("localhost:5000/web"), "localhost:5000/web");
        assert_eq!(repo_of("localhost:5000/web:1"), "localhost:5000/web");
        assert_eq!(repo_of("nginx:1"), "nginx");
        assert_eq!(repo_of(&format!("nginx@{D1}")), "nginx");
    }

    #[test]
    fn oversized_or_control_character_output_is_refused() {
        let big = out("80/tcp", &"x".repeat(MAX_OUTPUT));
        assert!(matches!(
            parse_inspect(&big, "nginx"),
            Err(InspectError::Malformed)
        ));
        let ctl = out("80/tcp", &format!("nginx@{D1}\u{7}"));
        assert!(matches!(
            parse_inspect(&ctl, "nginx"),
            Err(InspectError::Malformed)
        ));
        let many = out(&"80/tcp\n".repeat(MAX_LINES), &format!("nginx@{D1}"));
        assert!(matches!(
            parse_inspect(&many, "nginx"),
            Err(InspectError::Malformed)
        ));
    }

    #[test]
    fn garbled_sections_and_ports_are_refused() {
        let ok = format!("nginx@{D1}");
        let bad = [
            String::new(),
            "no markers".to_owned(),
            format!("@@digests\n{ok}"),
            out("eighty/tcp", &ok),
            out("0/tcp", &ok),
            out("70000/tcp", &ok),
            out("80", &ok),
            out("80/TCP", &ok),
        ];
        for b in &bad {
            assert!(
                matches!(parse_inspect(b, "nginx"), Err(InspectError::Malformed)),
                "{b:?}"
            );
        }
    }
}
