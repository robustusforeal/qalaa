# Changelog

What changed for people who run Qalaa. Read **Before you upgrade** for every version between yours and the new one. How to upgrade: [docs/install.md](docs/install.md#upgrade).

## [Unreleased]

## [0.1.0-alpha.2] - 2026-12-26

### Before you upgrade

- Back up the database. New migrations run at start and only move forward.
- Every user signs in again once after the upgrade.
- Run one panel per database. A second panel on the same database now refuses to start.
- Update the proxy on each server (`scripts/proxy-update.sh`) to get the new limits, and before you use gradual rollout, rate limits or blocked addresses.
- Boolean settings such as `QALAA_COOKIE_SECURE` are strict: a value other than `1`, `true`, `yes`, `0`, `false` or `no` stops start up.
- Container images of `0.1.0-alpha.1` do not start. Use the images of the new version.

### Added

- Stacks from a compose file, builds from source without a Dockerfile, preview deployments for pull requests, gradual rollout, projects with environments.
- Sign-in with an OpenID Connect provider (optionally keeping roles in step with its groups), per-app permissions, password reset by one-time token, replacing the authenticator and renewing recovery codes.
- Managed databases and templates, volume backup and restore, MySQL restore drills, server recovery, moving apps.
- A command line tool, API tokens and `/api/v1`, a GitHub Action for deployments.
- Alerts with retries, muting for maintenance, outgoing webhooks, log search, `/metrics`, a public status page.
- An optional restricted database role for the audit log (`QALAA_MIGRATE_DATABASE_URL`, see [docs/hardening.md](docs/hardening.md#a-restricted-database-role)).
- "Update now" from the web page, DNS records at Cloudflare, sealing key and SSH key rotation.

### Changed

- The restricted database role has narrower rights on the audit export records; installs that already use it are updated at start.
- The panel limits how long a client may take to send a request, how many connections are open at once and how many passwords are hashed at once. A command on a server that answers with more than 16 MiB now fails. The proxy also checks only a few basic auth passwords at once.
- Creating a permanent token or downloading a backup asks you to confirm your identity.
- Destructive one-click actions ask for confirmation.
- Deleting an app, stack or database lets you keep its backup records.

### Fixed

- Many fixes to deploys, stacks, backups, restores, monitoring, alerts and the installer. Running `install.sh` again no longer adds a second sealing key.

## [0.1.0-alpha.1] - 2026-12-13

First pre-release. Early software: not for production use.
