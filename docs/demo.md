# Demo mode

`QALAA_DEMO=1` turns the panel into a public, read-only demo. A visitor opens every page and changes nothing. This page is the guarantee and the list of places that enforce it. This is phase 1 (enforcement). The sample data, the metrics generator and the nightly reset come later.

Never set it on a panel that manages real servers. Use a database of its own.

## What it does

- **Read only, on the server.** One layer wraps the whole router, including `/hooks/git/{app}` and `/api/v1`. It refuses every request that is not `GET`, `HEAD` or `OPTIONS` with `403` and the text "Disabled in the demo" (an HTML page, or JSON with code `demo_disabled` under `/api`). The only exceptions are `POST /login`, `POST /logout` and `POST /demo/enter`. Hidden buttons are not the guarantee.
- **No sockets for the terminal or logs.** Any path ending in `/ws` (container terminal, log stream) is refused as a read. So is `/servers/key`, which would write the panel's SSH key.
- **No outgoing connections.** `qalaa_core::egress::disable()` runs once at start. Every place that dials checks `egress::check()` first and returns the error "outgoing connections are disabled in the demo" instead of opening a socket. The workers never start.
- **Demo sign-in.** The login page shows "Continue to the demo". It signs in as the built-in user `demo`, a viewer. The user is created at start. Its stored hash is not a valid password hash, so no password can match it. Setup, invites, 2FA enrol, password change and API token creation are POST routes, so they are refused like every other write.
- **Banner** on every HTML page, in English and Arabic, linking to [install.md](install.md). It is added by the same layer, so no page can forget it.
- **Rate limit** of 240 requests a minute per client address (the same address rule as the login limiter, see `QALAA_TRUST_PROXY`). Over it: `429` with `Retry-After`.
- **Cookies.** No analytics and no tracking. The cookies are the session, the CSRF token (needed to sign in at all) and the language choice, all HttpOnly and SameSite=Strict.

## Every place that opens a socket or runs SSH

| Place | Gate |
| --- | --- |
| `qalaa-ssh` `SshDocker::open_with` (every command, deploy, build, backup, database job, log view, terminal, image pull) | `egress::check()` |
| `qalaa-ssh` `fetch_host_key_fingerprint` (server add and re-pin) | `egress::check()` |
| `qalaa-web` `monitor_notify::post_json` (alert webhook and channels) and its `SystemResolver` | `egress::check()` |
| `qalaa-web` `alerts::Alerts::send` (SMTP mail) | `egress::check()`, and `Alerts::disabled()` at start |
| `qalaa-web` `s3::S3Store::connect` (backups, restores, drills, audit export, downloads) | `egress::check()` |
| `qalaa-web` `domains::resolve` (DNS probe of a domain) | `egress::check()`, answers "no address" |
| `qalaa-web` build, backup and monitor workers | not started in `main.rs` |
| `qalaa-proxy` (ACME certificates) | a separate binary, not part of the demo host: do not run it there |
| Postgres (`QALAA_DATABASE_URL`) | the panel's own database, the one connection that stays |
| The demo's own HTTPS certificate | terminated by the reverse proxy in front of the panel, not by the panel |
| `qalaa-cli` | talks to a panel over HTTP, never from inside it |

Registry pulls, git clones and webhooks to a git host all run on a target server over SSH, so they are covered by the first row.

## Tests

- `crates/qalaa-web/tests/demo_routes.rs` reads the route tables in `web/mod.rs` and `web/api.rs`, and sends every write route to a demo router. It fails if a route is registered in any other file.
- `crates/qalaa-web/tests/demo_flow.rs` (needs `QALAA_TEST_DATABASE_URL`) covers the sign-in button, the viewer, and that the entry does not exist outside demo mode.
- Unit tests of the gate and the banner are in `web/demo.rs`.
