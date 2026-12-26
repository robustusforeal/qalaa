# Releases

Releases are built by [`.github/workflows/release.yml`](../.github/workflows/release.yml). It runs only when a tag `v*` is pushed, or by hand as a dry run that publishes nothing. There is no scheduled run.

> **Status:** the workflow has been checked with `actionlint` and read carefully, but it has **not** been run on a real tag yet. Run the dry run first (below), and expect to fix small things on the first real release.

## What a release contains

| File | What it is |
|------|-----------|
| `qalaa-X.Y.Z-linux-x86_64.tar.gz`, `qalaa-X.Y.Z-linux-aarch64.tar.gz` | `qalaa-web`, `qalaa-proxy`, `qalaa` (the [command line tool](cli.md)), `LICENSE`, `README.md`. Built on Ubuntu 22.04, dynamically linked against glibc and (for the proxy) libssl3. A fully static musl build is not possible while the proxy uses Pingora with OpenSSL. |
| `qalaa-cli-X.Y.Z-macos-aarch64.tar.gz`, `qalaa-cli-X.Y.Z-macos-x86_64.tar.gz`, `qalaa-cli-X.Y.Z-windows-x86_64.zip` | The `qalaa` command line tool alone, with `LICENSE` and `README.md`. Built on the matching runner; rustls, no OpenSSL. Each archive is started once with `qalaa --help` in the build. |
| `SHA256SUMS` | SHA-256 of every other file in the release. |
| `SHA256SUMS.sigstore.json` | Keyless Sigstore signature of `SHA256SUMS` (a cosign bundle). |
| `qalaa-web-X.Y.Z.cdx.json`, `qalaa-proxy-X.Y.Z.cdx.json` | CycloneDX SBOM of the Rust dependencies (`cargo-cyclonedx`). |
| `qalaa-image-X.Y.Z.cdx.json`, `qalaa-proxy-image-X.Y.Z.cdx.json` | CycloneDX SBOM of each container image (`syft`). |

Also published:

- The images `ghcr.io/robustusforeal/qalaa:X.Y.Z` (the panel) and `ghcr.io/robustusforeal/qalaa-proxy:X.Y.Z` (the proxy alone), and `latest` of each for stable releases. Each is a multi-arch manifest for `linux/amd64` and `linux/arm64`, signed with cosign (keyless).
- GitHub build provenance attestations for the image and for every file in `SHA256SUMS`.

Because the SBOMs are listed in `SHA256SUMS`, the one signature covers them too.

## Cut a release

1. Decide the version (SemVer). Set `version` under `[workspace.package]` in `Cargo.toml`, run `cargo update --workspace` so `Cargo.lock` follows. In [CHANGELOG.md](../CHANGELOG.md), rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` and start a new empty `Unreleased` section above it. Open a pull request. The release notes are that section, followed by the list GitHub generates from the merged pull requests. The release workflow refuses a tag whose version has no section.
2. Merge it. Wait for `check` and `secret-scan` to be green on `main`. The release workflow refuses a commit that is not on `main` or has no green run of both.
3. **Dry run.** Actions, Release, Run workflow, on `main`. It builds the binaries (Linux, and the CLI for macOS and Windows) and both image architectures, produces the SBOM and `SHA256SUMS`, and checks them. It does not push the image, sign anything or create a release. The version it uses ends in `-dryrun`.
4. Tag the merge commit and push the tag. The tag must equal the Cargo version with a `v`:

   ```
   git switch main && git pull
   git tag -a v0.1.0 -m "Qalaa 0.1.0"
   git push origin v0.1.0
   ```

   A tag with a suffix (`v0.1.0-rc.1`) is a pre-release: it is marked so on GitHub and does not move the image tag `latest`.
5. Watch the run. When it ends, open the release and run the verification below yourself, once, before you tell anyone.

If a release is wrong, do not move or reuse the tag. Delete the GitHub release if needed, fix forward and tag the next patch version. If a bad image tag was published, publish the fixed version and say so in the notes.

Tip: protect tags `v*` in the repository settings so only maintainers can create them.

## Verify a download

Install `cosign` (v2 or newer) and, for the attestation checks, the GitHub CLI. Set the version, then download the files from the release page.

```
V=0.1.0
ID="https://github.com/robustusforeal/qalaa/.github/workflows/release.yml@refs/tags/v$V"
ISSUER="https://token.actions.githubusercontent.com"
```

**1. The signature of the checksum list.** The certificate identity must be this repository's release workflow at that tag. Anything else is a failure.

```
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "$ID" \
  --certificate-oidc-issuer "$ISSUER" \
  SHA256SUMS
```

**2. The files against the list.** Run it in the folder with the files you downloaded. `--ignore-missing` skips the ones you did not download.

```
sha256sum -c --ignore-missing SHA256SUMS
```

**3. Build provenance of a file** (proves which workflow run and commit built it):

```
gh attestation verify qalaa-$V-linux-x86_64.tar.gz --repo robustusforeal/qalaa
```

**4. The container image.** Use the digest if you can: tags can move, digests cannot.

```
cosign verify ghcr.io/robustusforeal/qalaa:$V \
  --certificate-identity "$ID" \
  --certificate-oidc-issuer "$ISSUER"

gh attestation verify oci://ghcr.io/robustusforeal/qalaa:$V --repo robustusforeal/qalaa
```

The proxy image is verified the same way: replace `qalaa:$V` with `qalaa-proxy:$V` in both commands.

## Use the SBOM

The SBOMs are plain CycloneDX JSON. After step 2 above shows they match the signed list:

```
jq '.components | length' qalaa-web-$V.cdx.json
jq -r '.components[] | "\(.name) \(.version)"' qalaa-web-$V.cdx.json | sort
```

Feed them to a scanner such as `grype sbom:qalaa-image-$V.cdx.json` or `osv-scanner --sbom qalaa-web-$V.cdx.json` to look for known vulnerabilities in what shipped.

## Notes for maintainers

- All third-party actions are pinned to full commit SHAs with the version in a comment. Update them on purpose, in a pull request, and read the diff of the action.
- The workflow uses only action versions that run on Node 24.
- Permissions are set per job and start from none. Signing uses the run's OIDC identity (`id-token: write`): there is no signing key to store, rotate or leak.
- Keep the file name `release.yml`: the signature identity that users verify contains it.
- The release job and the image job need `packages: write`, `contents: write`, `id-token: write` and `attestations: write`. If the repository restricts the default token, allow these for this workflow only.
- The first push of the image creates a private package on GHCR. Make it public once, in the package settings, or users cannot pull or verify it.
