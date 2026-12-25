# Demo mode

Hosting it: [demo-deploy.md](demo-deploy.md).

`QALAA_DEMO=1` turns the panel into a public, read-only demo. A visitor opens every page and changes nothing. This page is the guarantee and the list of places that enforce it. Phase 1 is the enforcement. Phase 2 is the sample data, the metrics generator, the canned logs and the nightly reset (the sections near the end).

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

## Sample data (phase 2)

The content lives in one file, `crates/qalaa-core/src/demo/content.rs`: 12 servers in 3 regions, 15 apps (one failed, one deploying, three managed databases), domains with certificates, twelve backup targets (at least one on every server) with 30 days of history (the newest backups of one fail), a firing monitor, alert channels, a status page and 30 days of activity. Every host ends in `.demo.invalid`, a reserved name that no lookup can resolve. Every key, token and password is random, made at seed time with the panel's own vault. None is written in the source, and nothing real is ever stored.

On the home page "Needs attention" shows the failed backup, the app whose health monitor fires, and that app's failed deployment.

### Run it locally with one command

```sh
export QALAA_DATABASE_URL=postgres://qalaa:qalaa@localhost:5432/qalaa_demo   # a database of its own
export QALAA_SECRET_KEY=$(head -c 32 /dev/urandom | base64)
QALAA_DEMO=1 qalaa-web
```

The first start of an empty demo database seeds itself. To wipe and fill it again by hand:

```sh
QALAA_DEMO=1 qalaa-web demo-seed
```

`demo-seed` refuses unless `QALAA_DEMO=1`, and refuses when the database holds any user other than the demo viewer, so it cannot empty a real panel by mistake. It runs in one transaction: either the whole demo is replaced or nothing changes. It prints the counts and exits, so it also works as a container health or reset command.

### Moving charts

In demo mode one background task writes a sample of CPU, memory, disk, server reachability, app health and certificate days every minute for every server, through the same `monitor::insert_samples` path the real worker uses. It opens no connection but the panel's own database. The numbers come from `demo/wave.rs`: a daily rhythm, a slow wander and occasional spikes, a pure function of the time, so the 30 days of history written at seed time (hourly rows beyond 48 hours, raw rows inside) join the live samples without a seam. One server runs hot. Short outages and failed probes appear in the history only, so the live view stays green.

### Canned logs

The app log page shows generated sample lines instead of calling SSH, and the log of a failed deployment shows the text stored with the sample deployment. The web terminal stays refused, and so does live log following (a WebSocket). Neither writes an audit row.

### Nightly reset

The panel reseeds itself every day at 03:00 UTC while it runs in demo mode (the same task as the samples, so the two never overlap). No timer is needed. To reset from outside, for example on every deploy, run the seed in the container:

```sh
docker exec qalaa-demo qalaa-web demo-seed
```

or a systemd timer:

```ini
# /etc/systemd/system/qalaa-demo-reset.timer
[Timer]
OnCalendar=*-*-* 03:00:00 UTC
[Install]
WantedBy=timers.target
```

with a service whose `ExecStart` is the `docker exec` line above. The reset keeps the demo viewer and its sessions, so a visitor who is signed in stays signed in.

### Tests

- `qalaa-core` unit tests: the number generator (bounded 0 to 100, repeatable, spikes happen, smooth), the content invariants (unique names, the reserved domain, nothing that looks like a key) and the fleet.
- `crates/qalaa-core/tests/demo_seed.rs` (needs `QALAA_TEST_DATABASE_URL`): counts after a seed, one or two "Needs attention" items, 30-day uptime, a live tick, and that seeding twice gives the same counts.
