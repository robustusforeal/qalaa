# Configuration

Qalaa is configured with environment variables only. There is no config file. Everything else (servers, apps, backup targets, alert rules, the alert webhook) is set in the panel and stored in the database, with secrets sealed by `QALAA_SECRET_KEY`.

This list was built by reading every `std::env::var` in `crates/`. If you add a variable in code, add it here in the same change: the `env_docs` test in `qalaa-core` fails when a `QALAA_` variable that the code reads is missing from this page.

## Panel (`qalaa-web`)

| Variable | Required | Default | Meaning |
|----------|----------|---------|---------|
| `QALAA_DATABASE_URL` | yes | none | Postgres connection URL, for example `postgres://qalaa:PASSWORD@127.0.0.1:5432/qalaa`. It holds a password: prefer `QALAA_DATABASE_URL_FILE`. Postgres 14 or newer. Migrations run at start. |
| `QALAA_DATABASE_URL_FILE` | no | none | Path of a file that holds the URL. Used only when `QALAA_DATABASE_URL` is not set. One trailing newline is trimmed. |
| `QALAA_SECRET_KEY` | yes | none | The sealing key: base64 of exactly 32 random bytes. Every stored secret (SSH keys, registry and S3 credentials, webhook secrets) is encrypted with it. Prefer `QALAA_SECRET_KEY_FILE`. **Losing it makes those secrets and the backups unreadable. It cannot be recovered. Keep a copy apart from the panel.** |
| `QALAA_SECRET_KEY_FILE` | no | none | Path of a file that holds the key. Used only when `QALAA_SECRET_KEY` is not set. |
| `QALAA_BIND` | no | `127.0.0.1:3000` | Address and port the panel listens on. Loopback by default: put a TLS reverse proxy in front of it before exposing it. |
| `QALAA_COOKIE_SECURE` | no | `true` | `Secure` flag on session cookies. Accepts `1`, `true`, `yes`, `0`, `false`, `no`, in any letter case and with spaces around. Unset or empty gives the default; any other value stops start up with a message that names the variable. `false` is refused unless `QALAA_BIND` is a loopback address. |
| `QALAA_TRUST_PROXY` | no | `false` | When `true`, the client IP (for rate limits and the audit log) is the right-most `X-Forwarded-For` entry. Set it only when exactly one reverse proxy sits in front and always adds that header, otherwise clients can forge their address. Same value forms as above. |
| `QALAA_SESSION_IDLE_MINUTES` | no | `30` | Minutes without a request that end a session. A whole number from 5 to 120. Unset or empty gives the default; anything else (out of range, not a number) stops start up with a message that names the variable and the bounds. Applies to sessions that are already open the next time the panel starts. |
| `QALAA_SESSION_MAX_HOURS` | no | `12` | Hours after sign-in that end a session, however active. A whole number from 1 to 24. Same rules as above. |
| `QALAA_RECORDING_RETENTION_DAYS` | no | off | Days to keep terminal recordings. A whole number from 1 to 3650: an hourly cleanup deletes older recordings and keeps the session rows. Unset or empty keeps recordings until an Owner deletes them. Out of range or not a number stops start up. See [monitoring.md](monitoring.md). |
| `QALAA_SSH_KEY_PATH` | no | `/var/lib/qalaa/ssh/target_ed25519` | Where the panel's own SSH private key lives. Created with mode 600 the first time an Owner or Admin opens the key page. See [install.md](install.md). |
| `QALAA_SSH_KEY_PASSPHRASE_FILE` | no | none | Path of a file that holds the passphrase of the SSH private keys, for keys stored with one. The file is read when a connection opens the key, a trailing newline is dropped, and the start fails if the file is missing or empty. Keep it mode 600: a warning is logged when other users can read it. One passphrase serves every key the panel uses. A key that needs a passphrase when none is set, or a wrong one, shows a clear status on the server list. The passphrase never appears in a log, an audit row or an error. |
| `QALAA_BUILD_CONCURRENCY` | no | `2` | Builds that may run at once across apps, from 1 to 8. A value outside the range is clamped, and a value that is not a number falls back to 2. See [builds.md](builds.md). |
| `QALAA_DEMO` | no | `false` | Public read-only demo. Every write is refused on the server, no outgoing connection is opened, and no worker starts. Never set it on a panel that manages real servers. See [demo.md](demo.md). Same value forms as above. |
| `QALAA_SMTP_URL` | no | none | SMTP server for email alerts, for example `smtps://user:PASSWORD@mail.example.com:465`. It holds a password: prefer `QALAA_SMTP_URL_FILE`. Alerts stay off unless this and `QALAA_ALERT_TO` are both set. With both set, the invite form also offers to email the invite link to the invited address. |
| `QALAA_SMTP_URL_FILE` | no | none | Path of a file that holds the SMTP URL. Used only when `QALAA_SMTP_URL` is not set. |
| `QALAA_ALERT_TO` | no | none | Alert recipients, separated by commas. |
| `QALAA_ALERT_FROM` | no | first recipient | Sender address of alert mail. |
| `QALAA_PUBLIC_URL` | no | none | Address of the panel, such as `https://qalaa.example.com`, used for the link inside alert mail. |
| `RUST_LOG` | no | `info` | Log filter in the standard `tracing` syntax, for example `info` or `qalaa_web=debug`. |

## Health check

`GET /healthz` needs no cookie and sets none. It answers `200` with `{"status":"ok"}` when a trivial database query works, and `503` with `{"status":"unavailable"}` otherwise. It shows no version and no host name.

`qalaa-web --healthcheck` calls that route on `QALAA_BIND` (a wildcard address such as `0.0.0.0` is checked on loopback) and exits `0` on a 200 answer and `1` otherwise. It reads no database URL and no key. The Docker image uses it as its `HEALTHCHECK`, because the image has no shell and no curl.

Secrets are never passed as command line arguments. The `_FILE` forms exist so a secret can live in a root-only file or a container secret instead of the process environment.

Invitations are valid for 72 hours, fixed in code. The session lifetimes are the two variables above, within hard bounds.

## Proxy (`qalaa-proxy`)

The proxy runs on a managed server, normally from the container image, and takes its routes from a versioned file that the panel writes. See [DESIGN.md](DESIGN.md).

| Variable | Required | Default | Meaning |
|----------|----------|---------|---------|
| `QALAA_PROXY_DIR` | no | `/var/lib/qalaa-proxy` | Volume directory that holds `routes.json`, the certificates and the ACME account. Mount it as a volume. |
| `QALAA_PROXY_HTTP` | no | `0.0.0.0:80` | HTTP listener (redirects, ACME HTTP-01 challenges and the health route). |
| `QALAA_PROXY_HTTPS` | no | `0.0.0.0:443` | HTTPS listener. The port in this value is also used for redirects. |
| `QALAA_PROXY_UPGRADE` | no | none | Set to `1` by `scripts/proxy-update.sh` for a zero-downtime update: the new proxy takes over the listening sockets from the running one. One-shot, and only honored while `upgrade.pending` exists in `QALAA_PROXY_DIR`. Do not set it by hand. |
| `QALAA_ACME_EMAIL` | no | none | Contact address for the ACME account. |
| `QALAA_ACME_DIRECTORY` | no | Let's Encrypt production | ACME directory URL. Use the Let's Encrypt staging directory while testing. |
| `QALAA_ACME_TOS_AGREED` | no | `false` | Must be `1` or `true` to accept the certificate authority's subscriber agreement. Without it no certificate is requested. |
| `RUST_LOG` | no | errors only | Log filter. The proxy logs only errors unless you set this, for example `info`. |

## Command line client (`qalaa`)

The client reads three variables. See [cli.md](cli.md).

| Variable | Required | Default | Meaning |
|----------|----------|---------|---------|
| `QALAA_URL` | no | none | The panel address, for example `https://panel.example.com`. |
| `QALAA_TOKEN` | no | none | An API token (`qlk_...`). It wins over a saved login. |
| `QALAA_CONFIG_DIR` | no | the user config folder | Where `credentials.json` is kept. |

## Tests only

| Variable | Meaning |
|----------|---------|
| `QALAA_TEST_DATABASE_URL` | Postgres URL for the integration tests (`cargo test -- --include-ignored`). Use a throwaway database, never the one the panel uses: the tests write rows and run migrations. |

## Example environment file

`install.sh` creates `/etc/qalaa/qalaa.env` (mode 600) with a generated `QALAA_SECRET_KEY`. A complete file looks like this, with your own values:

```
QALAA_DATABASE_URL=postgres://qalaa:PASSWORD@127.0.0.1:5432/qalaa
QALAA_SECRET_KEY=<44 characters of base64, generated once and backed up>
QALAA_BIND=127.0.0.1:3000
QALAA_TRUST_PROXY=true
QALAA_PUBLIC_URL=https://qalaa.example.com
```

To generate a key by hand:

```
head -c 32 /dev/urandom | base64
```
