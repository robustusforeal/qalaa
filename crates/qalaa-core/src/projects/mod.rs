//! Projects and environments: the rules that need no database. A project groups apps; each
//! has named environments (staging, production, ...). A promotion deploys the digest that
//! runs in one environment to the twin app of the next, and this module decides whether
//! that is allowed.

#[cfg(feature = "db")]
pub mod store;

use uuid::Uuid;

/// The environments a new project starts with.
pub const DEFAULT_ENVIRONMENTS: [&str; 2] = ["staging", "production"];

/// A project, environment or component name: lower-case letters, digits and hyphens.
pub fn valid_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && s.len() <= 30
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Where an app sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub project: Uuid,
    pub environment: Uuid,
}

/// The app that is promoted.
#[derive(Debug, Clone, Copy)]
pub struct Source<'a> {
    pub place: Place,
    /// A container is serving: the digest is one that really runs.
    pub running: bool,
    pub repo: &'a str,
    pub digest: &'a str,
}

/// The app of the same component in the target environment.
#[derive(Debug, Clone, Copy)]
pub struct Twin<'a> {
    pub repo: &'a str,
    pub digest: &'a str,
    /// A container of the twin is serving. A new app has a pinned digest but runs nothing.
    pub running: bool,
}

/// Why a promotion is refused. Each reason has a message in the catalogs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    SameEnvironment,
    OtherProject,
    NotRunning,
    NoTwin,
    RepoMismatch,
    AlreadyCurrent,
}

impl Refusal {
    pub fn key(self) -> &'static str {
        match self {
            Refusal::SameEnvironment => "promote.refused.same_environment",
            Refusal::OtherProject => "promote.refused.other_project",
            Refusal::NotRunning => "promote.refused.not_running",
            Refusal::NoTwin => "promote.refused.no_twin",
            Refusal::RepoMismatch => "promote.refused.repo_mismatch",
            Refusal::AlreadyCurrent => "promote.refused.already_current",
        }
    }
}

/// A promotion deploys the exact digest the source runs, so the twin must pull it from the
/// same image repository, and the source must be running it now. Nothing is created: a
/// missing twin is a refusal.
pub fn check_promote(
    source: &Source<'_>,
    target: Place,
    twin: Option<Twin<'_>>,
) -> Result<(), Refusal> {
    if target.project != source.place.project {
        return Err(Refusal::OtherProject);
    }
    if target.environment == source.place.environment {
        return Err(Refusal::SameEnvironment);
    }
    if !source.running {
        return Err(Refusal::NotRunning);
    }
    let twin = twin.ok_or(Refusal::NoTwin)?;
    if twin.repo != source.repo {
        return Err(Refusal::RepoMismatch);
    }
    if twin.running && twin.digest == source.digest {
        return Err(Refusal::AlreadyCurrent);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn place(p: u128, e: u128) -> Place {
        Place {
            project: Uuid::from_u128(p),
            environment: Uuid::from_u128(e),
        }
    }

    fn source(running: bool) -> Source<'static> {
        Source {
            place: place(1, 10),
            running,
            repo: "ghcr.io/acme/web",
            digest: A,
        }
    }

    fn twin(repo: &'static str, digest: &'static str) -> Option<Twin<'static>> {
        Some(Twin {
            repo,
            digest,
            running: true,
        })
    }

    #[test]
    fn a_twin_that_has_the_digest_but_runs_nothing_still_gets_the_promotion() {
        let idle = Some(Twin {
            repo: "ghcr.io/acme/web",
            digest: A,
            running: false,
        });
        assert_eq!(check_promote(&source(true), place(1, 11), idle), Ok(()));
    }

    #[test]
    fn names_are_lower_case_words() {
        let (long, too_long) = ("a".repeat(30), "a".repeat(31));
        for ok in ["web", "staging", "a1", "a-b", long.as_str()] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            "Web",
            "1a",
            "-a",
            "a_b",
            "a b",
            "a.b",
            too_long.as_str(),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn the_twin_in_another_environment_of_the_same_project_is_allowed() {
        let ok = check_promote(&source(true), place(1, 11), twin("ghcr.io/acme/web", B));
        assert_eq!(ok, Ok(()));
    }

    #[test]
    fn every_other_case_is_refused_with_its_reason() {
        let t = || twin("ghcr.io/acme/web", B);
        let run = source(true);
        let cases = [
            (
                check_promote(&run, place(2, 11), t()),
                Refusal::OtherProject,
            ),
            (
                check_promote(&run, place(1, 10), t()),
                Refusal::SameEnvironment,
            ),
            (
                check_promote(&source(false), place(1, 11), t()),
                Refusal::NotRunning,
            ),
            (check_promote(&run, place(1, 11), None), Refusal::NoTwin),
            (
                check_promote(&run, place(1, 11), twin("ghcr.io/acme/other", B)),
                Refusal::RepoMismatch,
            ),
            (
                check_promote(&run, place(1, 11), twin("ghcr.io/acme/web", A)),
                Refusal::AlreadyCurrent,
            ),
        ];
        for (got, want) in cases {
            assert_eq!(got, Err(want));
        }
    }

    #[test]
    fn every_refusal_has_its_own_key() {
        let all = [
            Refusal::SameEnvironment,
            Refusal::OtherProject,
            Refusal::NotRunning,
            Refusal::NoTwin,
            Refusal::RepoMismatch,
            Refusal::AlreadyCurrent,
        ];
        let keys: std::collections::BTreeSet<_> = all.iter().map(|r| r.key()).collect();
        assert_eq!(keys.len(), all.len());
    }
}
