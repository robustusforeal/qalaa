//! The command that scans one image on the app's server. The image is exported with
//! `docker save` into a private temporary directory and handed to the scanner as a read-only
//! file, so the scanner container gets no Docker socket and no network route to the image.
//! The image never leaves the server. Both references are checked and quoted.

use std::time::Duration;

use qalaa_core::runtime::RuntimeError;
use qalaa_core::scan::MAX_LINES;

use crate::SshDocker;
use crate::cmd::{image, quote};

/// A scan reads a whole image and may refresh its vulnerability data first.
pub const SCAN_LIMIT: Duration = Duration::from_secs(10 * 60);

/// One finding per line: id, severity, package, installed version, fixed version.
const TEMPLATE: &str = "{{range .Results}}{{range .Vulnerabilities}}{{.VulnerabilityID}}{{\"\\t\"}}{{.Severity}}{{\"\\t\"}}{{.PkgName}}{{\"\\t\"}}{{.InstalledVersion}}{{\"\\t\"}}{{.FixedVersion}}{{\"\\n\"}}{{end}}{{end}}";

/// The data of the scanner (its vulnerability database) lives in this named volume, so it
/// is refreshed by the scanner on its own schedule and not downloaded for every scan.
const CACHE_VOLUME: &str = "qalaa-scanner-cache";

pub fn scan_script(reference: &str, scanner: &str) -> Result<String, RuntimeError> {
    let img = image(reference)?;
    let scan = image(scanner)?;
    Ok(format!(
        "set -eu; t=$(mktemp -d); trap 'rm -rf \"$t\"' EXIT; chmod 755 \"$t\"; \
         docker save -o \"$t/image.tar\" {img}; chmod 644 \"$t/image.tar\"; \
         docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
         --pids-limit 256 --memory 1g --tmpfs /tmp \
         -v \"$t/image.tar:/image.tar:ro\" -v {CACHE_VOLUME}:/cache {scan} \
         image --input /image.tar --cache-dir /cache --quiet --format template \
         --template {tpl} > \"$t/out\"; head -n {MAX_LINES} \"$t/out\"",
        tpl = quote(TEMPLATE),
    ))
}

impl SshDocker {
    /// Output of the scanner, one finding per line. Fails when the scan did not finish.
    pub async fn scan_image(&self, reference: &str, scanner: &str) -> Result<String, RuntimeError> {
        self.run_with(&scan_script(reference, scanner)?, None, SCAN_LIMIT)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IMG: &str =
        "ghcr.io/acme/web@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SCANNER: &str = "ghcr.io/acme/scanner@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn the_scanner_gets_no_socket_no_privileges_and_a_read_only_root() {
        let Ok(s) = scan_script(IMG, SCANNER) else {
            panic!("a valid pair must build");
        };
        assert!(!s.contains("docker.sock"));
        for flag in ["--read-only", "--cap-drop ALL", "no-new-privileges", "--rm"] {
            assert!(s.contains(flag), "{flag}");
        }
        assert!(s.contains(&format!("'{IMG}'")) && s.contains(&format!("'{SCANNER}'")));
        assert!(s.contains("/image.tar:/image.tar:ro"));
    }

    #[test]
    fn a_reference_that_is_not_pinned_or_has_shell_syntax_is_refused() {
        for bad in [
            "ghcr.io/acme/web:latest",
            "ghcr.io/acme/web@sha256:abc",
            "x; rm -rf /@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "",
        ] {
            assert!(scan_script(bad, SCANNER).is_err(), "{bad}");
            assert!(scan_script(IMG, bad).is_err(), "{bad}");
        }
    }
}
