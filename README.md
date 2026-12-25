<p align="center">
  <img src="docs/assets/logo.svg" alt="Qalaa" width="300">
</p>

<p align="center"><b>A modern, open-source, self-hosted PaaS written 100% in Rust.</b></p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL_3.0-blue"></a>
  <a href="https://github.com/robustusforeal/qalaa/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/robustusforeal/qalaa/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Rust" src="https://img.shields.io/badge/rust-2024_edition-orange?logo=rust">
  <img alt="Status: pre-alpha" src="https://img.shields.io/badge/status-pre_alpha-red">
  <a href="CONTRIBUTING.md"><img alt="PRs welcome" src="https://img.shields.io/badge/PRs-welcome-brightgreen"></a>
</p>

<p align="center"><a href="README.ar.md">العربية</a></p>

<p align="center"><a href="https://qalaa.cloud">qalaa.cloud</a></p>

> **Status: pre-alpha.** The panel is feature-complete for phases 1 and 2 in code and tests, but it has not had a long real-world trial. Do not run it on a server you care about yet.

Qalaa is for people who run their own Docker servers and want a web panel to deploy, roll back, back up and watch their apps, without installing an agent on those servers and without handing control to a hosted service. The panel and the reverse proxy are written in Rust.

<p align="center">
  <img src="docs/assets/demo/home-en.webp" alt="Qalaa home page: servers, load, services and backups at a glance" width="49%">
  <img src="docs/assets/demo/home-ar.webp" alt="The same home page in Arabic, laid out right to left" width="49%">
</p>
<p align="center">
  <img src="docs/assets/demo/servers-en.webp" alt="Servers table with load, services and last backup" width="49%">
  <img src="docs/assets/demo/search-en.webp" alt="Quick search across servers, apps and domains" width="49%">
</p>
<p align="center"><sub>Captured from the read-only demo mode with made-up data (see <a href="docs/demo.md">docs/demo.md</a>).</sub></p>

## Why Qalaa

- **One language, one binary story.** Panel, SSH client and proxy are all Rust. No Node services to patch.
- **No agent on your servers.** Qalaa drives Docker over plain SSH, with the host key pinned when you add a server. An unknown or changed key is refused.
- **Safe by default.** Two-factor authentication for every role, an append-only audit log, secrets never in argv or logs.
- **Arabic and English from day one**, with real RTL layout and a CI check that fails on a missing translation key.
- **Open for good.** AGPL-3.0, developed in public, contributions by DCO.

## Features

Implemented and covered by unit tests (not yet run against a real production server):

- [x] JSON API with tokens for CI/CD, and a GitHub Action for digest deploys ([docs/api.md](docs/api.md))
- [x] Login with mandatory 2FA, roles Owner, Admin and Viewer, invites, append-only audit log
- [x] Add servers over SSH with a pinned host key; an unknown or changed key is refused
- [x] Deploy by image digest with health checks, zero-downtime switch and rollback
- [x] Managed reverse proxy (Pingora) with versioned config and drift detection
- [x] Encrypted secrets, never in argv or logs
- [x] Builds from a Git repository, private registries, service templates
- [x] Backups to local disk and S3-compatible storage with restore drills, encrypted audit export
- [x] Monitoring, alerts (email, webhook, chat channels) and log viewing
- [x] Owner-only container terminal with every session audited
- [x] Adopt a container that already runs on a server as an app. Registration only: the container is not stopped, renamed or relabelled, its env is not read, and the first deploy replaces it
- [x] Opt-in public status page for the apps you choose: state, 90 day uptime and recent incidents, no login, nothing internal ([docs/monitoring.md](docs/monitoring.md#public-status-page))
- [x] Import apps from another panel's export: preview first, registration only (nothing deployed or fetched), env values sealed, safe to repeat ([docs/import.md](docs/import.md))
- [x] Arabic (RTL) and English, with a CI check for missing translation keys
- [x] `qalaa` command line tool for the API: `login`, `apps`, `status`, `logs`, `deploy`, `rollback` ([docs/cli.md](docs/cli.md))
- [x] See and end your own sessions: list with the current one marked, end one or all others ([docs/sessions.md](docs/sessions.md))

Workspace as code: a declarative file with a reviewed plan ([docs/workspace.md](docs/workspace.md)). Plan and apply exist; deletion and export do not yet.

## Architecture

```
  Browser (ar / en)
       |  HTTPS + session + 2FA
       v
  qalaa-web  (Leptos SSR on Axum)
  qalaa-core (types, audit log, Runtime trait)      <-> Postgres
  qalaa-ssh  (russh, pinned host keys)
       |  SSH
       v
  Your servers: Docker + qalaa-proxy (Pingora)
```

More in [docs/DESIGN.md](docs/DESIGN.md) (Arabic) and [docs/threat-model.md](docs/threat-model.md).

## Roadmap

| Phase | Goal |
|-------|------|
| 0 | Repository, skeleton, CI, audit log, SSH host key pinning (done) |
| 1 | Minimal usable panel: login with 2FA, add a server, deploy by digest, rollback (written, awaiting real-server trial) |
| 2 | Core completion: builds and registry, backups with restore drills, monitoring (written, awaiting real-server trial) |
| 3 | Hardening: long real-world trial on a dedicated server, external security review |
| 4 | Public announcement, one-line install, signed releases |

Also planned or started, outside the phases: deletion and export for [workspace as code](docs/workspace.md) and [image scanning before deploy](docs/image-scanning.md).

## Install

> No signed release is published yet: the release pipeline is written but has not run on a real tag. These steps describe the first release.

```bash
curl -fsSL https://raw.githubusercontent.com/robustusforeal/qalaa/main/install.sh | sudo sh
```

The installer verifies the SHA-256 checksum and, when `cosign` is present, the Sigstore signature. It creates a `qalaa` user, a systemd unit and `/etc/qalaa/qalaa.env` with a fresh `QALAA_SECRET_KEY`. Back that key up: without it the stored secrets and backups cannot be read.

- [docs/install.md](docs/install.md): requirements, manual install, Docker (`ghcr.io/robustusforeal/qalaa`), upgrade, uninstall, backing up the key
- [docs/configuration.md](docs/configuration.md): every environment variable
- [docs/release.md](docs/release.md): how a release is cut, and how to verify signatures and the SBOM

## Quick start (dev)

Requirements: Rust (stable), Postgres 14 or newer.

```bash
cargo install cargo-leptos
rustup target add wasm32-unknown-unknown

# the database URL is a secret: put it in a file, not on the command line
echo 'postgres://USER:PASSWORD@localhost/qalaa' > .qalaa-db-url   # git-ignored
export QALAA_DATABASE_URL_FILE=$PWD/.qalaa-db-url

cargo leptos watch -p qalaa-web     # http://127.0.0.1:3000 (English at /en)
```

All environment variables are listed in [docs/configuration.md](docs/configuration.md).
Local Postgres setup and test commands are documented in [docs/development.md](docs/development.md).

Optional email alert (one mail when a deploy or rollback fails, at most one per app per 10 minutes). These are environment variables only, never set in the UI:

| Variable | Meaning |
|----------|---------|
| `QALAA_SMTP_URL` | SMTP server, for example `smtps://user:pass@host:465`. It holds a password, so prefer `QALAA_SMTP_URL_FILE`. |
| `QALAA_ALERT_TO` | Recipients, separated by commas. Alerts stay off unless both this and the URL are set. |
| `QALAA_ALERT_FROM` | Optional sender address. Defaults to the first recipient. |
| `QALAA_PUBLIC_URL` | Optional address of the panel, such as `https://qalaa.example.com`, used for the link in the mail. |
| `QALAA_ALERT_LANG` | Optional language code of alert mail, `ar` (default) or `en`. |

The Owner can send a test alert from the Alerts page.

The built-in build, the image registry, the gated promote and the migration dry-run are described in [docs/builds.md](docs/builds.md). One environment variable belongs to them:

| Variable | Meaning |
|----------|---------|
| `QALAA_BUILD_CONCURRENCY` | Builds that may run at once across apps, 1 to 8. Default 2. |

Scheduled backups, restore drills and the audit export are described in [docs/backups.md](docs/backups.md). They add no environment variables: the S3 store, the targets and the schedules are set in the panel, and the store keys are sealed with `QALAA_SECRET_KEY`. Keep a copy of that key apart from the panel, because without it no backup can be read.

Monitoring, alert rules, the alert webhook and the recorded container terminal are described in [docs/monitoring.md](docs/monitoring.md). They add no environment variables either: email alerts use the settings above, and the webhook address and its signing secret are set in the panel and sealed with `QALAA_SECRET_KEY`.

Checks used by CI (see [CONTRIBUTING.md](CONTRIBUTING.md)):

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --include-ignored   # needs QALAA_TEST_DATABASE_URL
```

`qalaa-proxy` builds on Linux only (Pingora does not support Windows); on Windows add `--exclude qalaa-proxy`.

## Documentation

The full list is the [documentation index](docs/README.md). The main pages:

[Install](docs/install.md), [configuration](docs/configuration.md), [troubleshooting](docs/troubleshooting.md), [hardening](docs/hardening.md), [roles](docs/roles.md), [domains](docs/domains.md), [databases](docs/databases.md), [stacks](docs/stacks.md), [adopting containers](docs/adopt.md), [builds](docs/builds.md), [backups](docs/backups.md), [monitoring](docs/monitoring.md), [outgoing webhooks](docs/webhooks.md), [API](docs/api.md), [CLI](docs/cli.md), [demo mode](docs/demo.md), [architecture](docs/architecture.md), [ports](docs/ports.md), [what runs on your servers](docs/what-runs-on-your-servers.md), [audit actions](docs/audit-actions.md), [threat model](docs/threat-model.md).

## Contributing

Contributions are welcome. Every commit needs a `Signed-off-by` line (DCO): use `git commit -s`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report vulnerabilities privately, not in public issues. See [SECURITY.md](SECURITY.md).

## License

[AGPL-3.0](LICENSE). The license covers Qalaa itself; it does not impose a license on the apps you deploy with it.
