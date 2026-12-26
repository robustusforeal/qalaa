# Architecture overview

This page is for contributors who do not read Arabic. The longer design document is [DESIGN.md](DESIGN.md) (Arabic). This page only says what the code does today. For the security side see [threat-model.md](threat-model.md).

Qalaa is one Cargo workspace with five crates ([`Cargo.toml`](../Cargo.toml)). The panel runs as one process, `qalaa-web`, next to one Postgres database. It manages servers over SSH and installs no agent on them.

## The five crates

| Crate | What it owns | Start reading |
|-------|--------------|---------------|
| `qalaa-core` | Domain types and rules that need no network: roles and the permission policy, the audit log, secrets and sealing, the deploy state machine, the route file format, backup and monitoring rules, translations, and the database access (behind the `db` feature). | [`src/lib.rs`](../crates/qalaa-core/src/lib.rs) |
| `qalaa-ssh` | Docker over plain SSH with host key pinning. It builds every shell command from validated parts and implements the `Runtime` trait of core. | [`src/lib.rs`](../crates/qalaa-ssh/src/lib.rs), [`src/cmd.rs`](../crates/qalaa-ssh/src/cmd.rs) |
| `qalaa-web` | The panel: Axum routes, HTML pages (Arabic by default, English at `/en`), the JSON API, and the background workers. | [`src/main.rs`](../crates/qalaa-web/src/main.rs), [`src/web/mod.rs`](../crates/qalaa-web/src/web/mod.rs) |
| `qalaa-proxy` | The reverse proxy that runs on each app server (Pingora, Unix only): route file, TLS, ACME, access rules, rate limits. | [`src/lib.rs`](../crates/qalaa-proxy/src/lib.rs), [`src/router.rs`](../crates/qalaa-proxy/src/router.rs) |
| `qalaa-cli` | The `qalaa` command line client for the panel's `/api/v1`. | [`src/lib.rs`](../crates/qalaa-cli/src/lib.rs) |

Dependencies point one way: `qalaa-web` uses `qalaa-core` and `qalaa-ssh`; `qalaa-ssh` and `qalaa-proxy` use `qalaa-core`. `qalaa-cli` depends on none of the other crates and talks to the panel only over HTTP. The proxy and the panel share the route file types in [`proxy/config.rs`](../crates/qalaa-core/src/proxy/config.rs), so the file the panel writes is the file the proxy validates.

## Inside the panel

`crates/qalaa-web/src/web` has one folder per feature (`apps`, `deploys`, `domains`, `servers`, `backups`, `monitoring`, `auth`, `settings`, `home`). Each folder's `mod.rs` registers that feature's routes and `web/mod.rs` only merges them. Files beside `mod.rs` at the top are what every feature shares (state, the request context, HTML helpers). A new page goes in its feature's folder, with its route in that folder's `mod.rs`.

Pages are built with the `html!` macro in [`web/markup.rs`](../crates/qalaa-web/src/web/markup.rs). It takes numbers, ids, fixed text and `Markup`, and nothing else, so a name or any other `String` does not compile until it goes through `esc`. `Markup::trusted` skips that check; each use is counted in `tests/style_guards.rs`. It is a small type of our own rather than a template crate: the compiler does the enforcing, and it adds no dependency.

## Inside core

`crates/qalaa-core/src` groups code by topic. A topic folder's `mod.rs` holds its rules and types, which need no database, and `store.rs` beside it holds the SQL, behind the `db` feature. New code goes in its topic's folder. A new topic starts as one file and becomes a folder when it gets a second one.

## Picture

```
 Browser, CLI, CI  ---HTTPS--->  qalaa-web (Axum)  ---sqlx--->  Postgres
                                   |   |   |
                                   |   |   +-- workers: build, backup, monitor, ops, recovery
                                   |   |
                                   |   +-- qalaa-core (policy, audit, deploy_flow, proxy_config)
                                   |
                                   +-- qalaa-ssh  ---SSH, pinned host key--->  app server
                                                                                 |
                                         docker (your containers, databases)  <--+
                                         qalaa-proxy  <-- ~/.qalaa/proxy/routes.json
```

## How a deploy flows

1. **Click or API call.** The Deploy button ([`web/deploys/deploy.rs`](../crates/qalaa-web/src/web/deploys/deploy.rs), `deploy_post`) and the API (`web/api.rs`) check the session or token, then the policy (`ManageApps`), the deploy rules and the idempotency key. They record a deployment row and answer. No request waits for the work.
2. **Background task.** `run_job_with` in the same file runs the job. A rollback is the same job with `rollback_of` set. A second deploy of an app that is already deploying is refused.
3. **State machine.** [`deploy/flow.rs`](../crates/qalaa-core/src/deploy/flow.rs) takes a `Runtime` and a `Plan` and does: pull the image by digest, start the new container, poll its health, switch the proxy to it, stop the old container. If the new container never becomes healthy or the proxy cannot be switched, the old container keeps running and the new one is removed after its logs are captured. The failure codes are stable (`pull_failed`, `start_failed`, `container_exited`, `health_timeout`, `proxy_switch_failed`).
4. **SSH.** `qalaa-ssh` implements `Runtime`. Each step is one command built in `cmd.rs`. The environment travels on stdin into a mode 600 file on tmpfs, never in an argument list.
5. **Proxy switch.** [`proxy/apply.rs`](../crates/qalaa-core/src/proxy/apply.rs) regenerates the route file from the database, writes it over SSH, reads it back and compares its SHA-256. `qalaa-proxy` reloads the file without dropping connections. See [domains.md](domains.md).
6. **Record.** The outcome, the error code and the redacted log are stored. A failure can send one alert mail. Automatic rollback (`web/deploys/autorollback.rs`) is optional and off by default. See [auto-rollback.md](auto-rollback.md).

Tests that show this flow:

- `deploy/flow.rs`, its unit tests (`healthy_deploy_stops_the_old_container_last`, `never_healthy_times_out_and_keeps_the_old_container`).
- [`crates/qalaa-core/tests/apps_deploy.rs`](../crates/qalaa-core/tests/apps_deploy.rs): deployments, exclusion and rollback against Postgres.
- [`crates/qalaa-core/tests/proxy_apply.rs`](../crates/qalaa-core/tests/proxy_apply.rs): the write, read back and drift logic.
- [`crates/qalaa-web/tests/api_guards.rs`](../crates/qalaa-web/tests/api_guards.rs): the API deploy path.

## Where state lives

| State | Where |
|-------|-------|
| Users, sessions, servers, apps, deployments, domains, backups, alert rules, settings | Postgres, tables created by [`crates/qalaa-core/migrations`](../crates/qalaa-core/migrations). Migrations run at start. |
| The audit log | Postgres, an append-only table (a trigger rejects `UPDATE`, `DELETE` and `TRUNCATE`). A daily export goes to the S3 store. |
| Secrets (app environment, store keys, webhook secrets, second factors) | Postgres, sealed with AES-256-GCM using `QALAA_SECRET_KEY`. |
| The panel's SSH private key | A file on the panel host, `QALAA_SSH_KEY_PATH`. |
| Backups and audit export | An S3-compatible bucket, encrypted in the panel first. See [backups.md](backups.md). |
| Containers, volumes, the env file at deploy time | The app servers, under Docker. |
| Route file, certificates, ACME account | `~/.qalaa/proxy` on each app server. |

## What runs in the background

`qalaa-web` starts these in [`main.rs`](../crates/qalaa-web/src/main.rs) after the migrations, through the `start_*` functions in [`web/mod.rs`](../crates/qalaa-web/src/web/mod.rs). None of them starts in demo mode.

| Worker | File | What it does |
|--------|------|--------------|
| Build | [`build_worker.rs`](../crates/qalaa-web/src/web/deploys/build_worker.rs) | Takes queued builds from the `builds` table and runs them on the builder server. See [builds.md](builds.md). |
| Backup | [`backup_worker.rs`](../crates/qalaa-web/src/web/backups/backup_worker.rs) | Once a minute, queues due backups, restore drills and the audit export, and runs them. |
| Monitor | [`monitor_worker.rs`](../crates/qalaa-web/src/web/monitoring/monitor_worker.rs) | Once a minute, collects numbers from every server in one SSH command, stores them and checks the alert rules. See [monitoring.md](monitoring.md). |
| Ops | [`ops_worker.rs`](../crates/qalaa-web/src/web/servers/ops_worker.rs) | App jobs, Docker cleanup and the server security checks. |
| Recovery | [`recovery_worker.rs`](../crates/qalaa-web/src/web/servers/recovery_worker.rs) | Runs a recovery the Owner confirmed, and takes up one a stopped panel left running. See [recovery.md](recovery.md). |

Other work runs in tasks started by a request, for example outgoing webhook delivery ([`outgoing.rs`](../crates/qalaa-web/src/web/monitoring/outgoing.rs)) and the deploy itself. What must happen once is claimed in Postgres (row locks, `SKIP LOCKED`, unique indexes), but the tick lives in the process, so the panel is meant to run as one instance.

## Where to read next

- Permissions: [roles.md](roles.md) and [`auth/policy.rs`](../crates/qalaa-core/src/auth/policy.rs).
- Audit actions: [audit-actions.md](audit-actions.md).
- Commands run on servers: [what-runs-on-your-servers.md](what-runs-on-your-servers.md).
- Adding a language: [translating.md](translating.md).
