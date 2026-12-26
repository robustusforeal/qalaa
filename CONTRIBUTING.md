# Contributing to Qalaa

Thank you for helping. Qalaa is pre-alpha, so small focused changes are easiest to review.

## Where to start

Issues labelled [`good first issue`](https://github.com/robustusforeal/qalaa/labels/good%20first%20issue) are small and self-contained. Comment on one before you start so two people do not do the same work. Open a draft PR early if you want feedback.

## Pull requests

One focused change per pull request. The template asks what changed, why, and which checks you ran.

## Developer Certificate of Origin (DCO)

Qalaa uses the [DCO](https://developercertificate.org/) instead of a CLA. By signing off a commit you state that you wrote the change, or have the right to submit it under the project license (AGPL-3.0).

Add a sign-off to every commit:

```bash
git commit -s -m "fix: refuse empty host key pin"
```

This appends a line such as `Signed-off-by: Your Name <you@example.com>`. Pull requests with unsigned commits cannot be merged. If you forgot, run `git rebase --signoff main` and push again.

**No copied code.** Do not copy code from any project whose license is not compatible with AGPL-3.0. Ideas are fine, code is not.

## Build and test

You need [rustup](https://rustup.rs), which installs the Rust version named in `rust-toolchain.toml` (see [Pinned tools](#pinned-tools)), and Postgres 14 or newer. See [docs/development.md](docs/development.md) for a one-command test database and the rules for migrations (how to choose the next number, and why applied migrations are never edited). The pages are listed in the [documentation index](docs/README.md); [docs/architecture.md](docs/architecture.md) is a good first read.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
export QALAA_TEST_DATABASE_URL="postgres://USER:PASSWORD@localhost:5432/qalaa_test"
cargo test --workspace -- --include-ignored
```

- `qalaa-proxy` uses Pingora and builds on Unix only. On Windows add `--exclude qalaa-proxy` to the clippy and test commands; CI checks it on Linux.
- Tests marked `#[ignore]` need a real Postgres, which is why `QALAA_TEST_DATABASE_URL` must be set for `--include-ignored`.
- Translation keys: `cargo test -p qalaa-web --test i18n_keys` (CI also runs `cargo test -p qalaa-core i18n`). How to fix a text or add a language is in [docs/translating.md](docs/translating.md).
- Heavy builds are slow on small machines: run one cargo job at a time.

## What CI checks

Every pull request must pass the `CI` workflow: format, clippy with warnings denied, the full test suite against Postgres, the proxy build and tests, the translation key check, the deploy action tests, the repository rules (`scripts/repo-check.sh`: Rust files live in `crates/` or `fuzz/`, actions are pinned by SHA), the minimum supported Rust version (MSRV), ShellCheck on `install.sh`, `scripts/proxy-update.sh`, `deploy/demo/check.sh`, `scripts/e2e/deploy.sh`, the self-update script and its tests (`scripts/self-update-test.sh` also runs it against stubbed tools) and `scripts/install-test.sh` (which also runs: the installer must keep an existing sealing key), `cargo deny` (licenses and sources) and a secret scan, and on pull requests a build of both Docker images. The `End to end` workflow runs a real deploy (see [docs/development.md](docs/development.md)). The `Audit` workflow checks advisories separately. Run the commands above before you push.

## Changelog

A change that users or operators notice gets a line under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md). Anything they must do before or after upgrading goes under "Before you upgrade".

## Pinned tools

Builds use fixed tool versions, so a release can be rebuilt and a new lint never turns an unrelated pull request red. Move a pin in a pull request of its own.

| Tool | Where it is pinned | How to move it |
|------|--------------------|----------------|
| Rust (local, CI, releases, images) | `channel` in `rust-toolchain.toml` | Change the version and fix what the new clippy reports. |
| Nightly Rust for fuzzing | `RUSTUP_TOOLCHAIN` of the `fuzz` job in `ci.yml` | Change the date and check that the job passes. |
| `cargo-fuzz` | the `Install cargo-fuzz` step in `ci.yml` | Change `--version`. |
| Playwright for the demo screenshots | `scripts/demo-shots/package-lock.json` | `npm update --package-lock-only` in that folder. |
| GitHub Actions | the commit SHA after each `uses:`, with the version in a comment | Dependabot proposes them. `sh scripts/repo-check.sh` fails on an unpinned one. |

## Minimum supported Rust version

`rust-version` in `Cargo.toml` is the oldest compiler that builds every crate, and the `msrv` job in the CI workflow checks it with `--locked`. Raise it only when a dependency or a language feature we want needs it, in the same pull request as that change, and change `RUSTUP_TOOLCHAIN` of that job in `.github/workflows/ci.yml` with it. Never lower it without running that job. Dependabot proposes dependency, action and base image updates weekly; a dependency update that needs a newer Rust is a reason to raise the MSRV on purpose, not to merge it silently.

## Dependency checks

Two jobs look at `Cargo.lock` and `Cargo.toml`. Neither needs anything installed on your machine.

- **`deny` in the CI workflow** runs [`cargo deny`](https://github.com/EmbarkStudios/cargo-deny) with [`deny.toml`](deny.toml): every dependency must have a license on the allow list (Qalaa is AGPL-3.0-only, so permissive licenses and MPL-2.0 pass, strong copyleft does not) and must come from crates.io. Two versions of one crate only warn. To try it: `cargo install cargo-deny --locked` then `cargo deny check licenses bans sources`.
- **The `Audit` workflow** runs `cargo audit --deny warnings` against the RustSec advisory database on every pull request and once a week. Any advisory fails it, unmaintained and unsound ones included.

If a new dependency fails either job, first look for another crate. If none exists, the exception goes in the same pull request, with the reason next to it:

- a license: an `exceptions` entry for that one crate in `deny.toml`;
- an advisory: its id in `ignore` in `.cargo/audit.toml`, with a comment that says why it does not apply and when to remove it.

A pull request that adds an exception without a reason is not merged.

## Rules for every change

- **No secrets in the repository**, in command-line arguments, or in logs. Read them from the environment or a file. A CI secret scan runs on every push.
- **No hardcoded UI text.** Every string shown to a user is a key in `crates/qalaa-core/locales/ar.json` and `en.json`. English (`en.json`) is the reference catalog: add the key there first. Add the other languages in the same change; a key missing from another catalog shows the English text, but a coverage test fails when a catalog loses a key listed in `crates/qalaa-core/locales/baseline/<code>.txt`.
- **Arabic UI text is Modern Standard Arabic.** Do not use double hyphens, long dashes or double underscores in user-facing text. Use "-" for an empty table cell.
- **Server decides.** Every handler checks the session and the permission itself. Never rely on the UI to hide an action.
- **Errors are not swallowed.** Log the detail, show the user a reason and a reference.
- Write a test with the change. Security-relevant behavior (refusals, audit, redaction) needs a test that fails on the old code.
- Keep files small and focused, prefer immutable data, avoid `unwrap` and `expect` outside tests.

## Adding an app to the store

An app is one entry in `TEMPLATES` in `crates/qalaa-core/src/templates.rs`. Give it a pinned version tag (never `latest`), the port and health path, the upstream project page and license, its minimum memory and disk, and a category. Write the description under `template.<id>.desc` in both `en.json` and `ar.json`. Mark every password or key as `Secret` (the operator types it) or `Generated` (Qalaa creates it); never give a secret a default. Data that must survive a deploy goes in a named volume, never a host path. Apps that need a command line or a privileged mode do not fit the store. The tests in that file check each entry, so a bad one fails CI.
## Commit messages

`type: description`, where type is one of `feat`, `fix`, `refactor`, `docs`, `test`, `chore`, `perf`, `ci`.

## Code of conduct

Be respectful. This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).
