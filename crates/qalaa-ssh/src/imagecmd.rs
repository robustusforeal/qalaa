//! Finds the digest behind an image tag, on the server that will run the image. The server's
//! own registry login and mirrors apply, and the panel itself contacts no registry.

use std::time::Duration;

use qalaa_core::deploy::{Digest, ImageRepo};
use qalaa_core::runtime::RuntimeError;

use crate::SshDocker;
use crate::cmd::quote;

/// The operator waits on the form, so this is far shorter than a deploy's pull limit.
const RESOLVE: Duration = Duration::from_secs(3 * 60);

fn valid_tag(tag: &str) -> bool {
    (1..=128).contains(&tag.len())
        && !tag.starts_with(['.', '-'])
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Asks the registry for the manifest first, which downloads nothing. A server without the
/// buildx plugin pulls the image instead and reads the digest Docker recorded for it.
fn resolve_cmd(repo: &ImageRepo, tag: &str) -> Result<String, RuntimeError> {
    if !valid_tag(tag) {
        return Err(RuntimeError::Command("refused unsafe image tag".into()));
    }
    let image = quote(&format!("{}:{tag}", repo.as_str()));
    Ok(format!(
        "if docker buildx version >/dev/null 2>&1; \
         then docker buildx imagetools inspect --format '{{{{.Manifest.Digest}}}}' {image}; \
         else docker pull -q {image} >/dev/null && \
         docker image inspect --format '{{{{range .RepoDigests}}}}{{{{println .}}}}{{{{end}}}}' {image}; fi"
    ))
}

/// Docker prints Docker Hub names short (`nginx`), whatever form was asked for.
fn short_name(repo: &str) -> &str {
    let rest = repo.strip_prefix("docker.io/").unwrap_or(repo);
    rest.strip_prefix("library/").unwrap_or(rest)
}

/// Either one bare digest, or `repo@digest` lines of which only the asked repository counts.
/// Docker can record several digests for one image, so more than one match gives no answer.
fn parse_resolved(repo: &ImageRepo, out: &str) -> Option<Digest> {
    let out = out.trim();
    if let Ok(d) = Digest::parse(out) {
        return Some(d);
    }
    let mut matches = out
        .lines()
        .filter_map(|l| l.trim().split_once('@'))
        .filter(|(name, _)| short_name(name) == short_name(repo.as_str()));
    let (_, digest) = matches.next()?;
    matches.next().is_none().then_some(())?;
    Digest::parse(digest).ok()
}

impl SshDocker {
    /// The digest that `repo:tag` points at right now.
    pub async fn resolve_digest(
        &self,
        repo: &ImageRepo,
        tag: &str,
    ) -> Result<Digest, RuntimeError> {
        let out = self
            .run_with(&resolve_cmd(repo, tag)?, None, RESOLVE)
            .await?;
        parse_resolved(repo, &out)
            .ok_or_else(|| RuntimeError::Command("no digest in the answer".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(s: &str) -> ImageRepo {
        ImageRepo::parse(s).unwrap()
    }

    fn digest(c: char) -> String {
        format!("sha256:{}", c.to_string().repeat(64))
    }

    #[test]
    fn the_command_quotes_the_reference_and_pulls_only_without_buildx() {
        let c = resolve_cmd(&repo("traefik/whoami"), "v1.10.3").unwrap();
        assert!(c.starts_with("if docker buildx version "), "{c}");
        assert!(
            c.contains(
                "then docker buildx imagetools inspect --format '{{.Manifest.Digest}}' \
                 'traefik/whoami:v1.10.3'; else "
            ),
            "{c}"
        );
        assert!(c.contains("docker pull -q 'traefik/whoami:v1.10.3'"), "{c}");
        assert!(
            c.contains("{{range .RepoDigests}}{{println .}}{{end}}"),
            "{c}"
        );
    }

    #[test]
    fn a_tag_that_could_leave_its_word_is_refused() {
        for bad in ["", "-f", ".x", "a b", "a;b", "a'b", "$(id)", "a/b"] {
            assert!(resolve_cmd(&repo("nginx"), bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_bare_digest_is_read() {
        let d = digest('a');
        let got = parse_resolved(&repo("nginx"), &format!("{d}\n")).unwrap();
        assert_eq!(got.as_str(), d);
    }

    #[test]
    fn repo_digest_lines_are_matched_by_repository() {
        let out = format!(
            "mirror.example/nginx@{}\nnginx@{}\n",
            digest('b'),
            digest('c')
        );
        for asked in ["nginx", "docker.io/library/nginx"] {
            let got = parse_resolved(&repo(asked), &out).unwrap();
            assert_eq!(got.as_str(), digest('c'), "{asked}");
        }
    }

    #[test]
    fn two_digests_for_the_repository_give_no_answer() {
        let out = format!("nginx@{}\nnginx@{}\n", digest('b'), digest('c'));
        assert!(parse_resolved(&repo("nginx"), &out).is_none());
    }

    #[test]
    fn anything_else_gives_no_digest() {
        let other = format!("redis@{}", digest('d'));
        for out in [
            "",
            "latest",
            "sha256:abc",
            "nginx@sha256:zz",
            other.as_str(),
        ] {
            assert!(parse_resolved(&repo("nginx"), out).is_none(), "{out:?}");
        }
    }
}
