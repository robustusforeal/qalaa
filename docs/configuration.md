# Configuration

Qalaa is configured with environment variables only. There is no config file. Everything else (servers, apps, backup targets, alert rules, the alert webhook) is set in the panel and stored in the database, with secrets sealed by `QALAA_SECRET_KEY`.

This list was built by reading every `std::env::var` in `crates/`. If you add a variable in code, add it here in the same change: the `env_docs` test in `qalaa-core` fails when a `QALAA_` variable that the code reads is missing from this page.

## Panel (`qalaa-web`)

| Variable | Required | Default | Meaning |
|----------|----------|---------|---------|
| `QALAA_DATABASE_URL` | yes | none | Postgres connection URL, for example `postgres://qalaa:PASSWORD@127.0.0.1:5432/qalaa`. It holds a password: prefer `QALAA_DATABASE_URL_FILE`. Postgres 14 or newer. Migrations run at start. |
| `QALAA_MIGRATE_DATABASE_URL` | no | unset | A second Postgres URL used only to run migrations at start (also by `reset-2fa` and `rotate-key`), so `QALAA_DATABASE_URL` can be a restricted role. `QALAA_MIGRATE_DATABASE_URL_FILE` works the same way. See [hardening.md](hardening.md#a-restricted-database-role). |
| `QALAA_DATABASE_URL_FILE` | no | none | Path of a file that holds the URL. Used only when `QALAA_DATABASE_URL` is not set. One trailing newline is trimmed. |
| `QALAA_DB_POOL_SIZE` | no | `5` | Database connections shared by the pages and the background workers, from 2 to 50. Raise it when the log says that all of them are in use, and keep it below the `max_connections` of Postgres. The panel holds one more for its instance lock. A request waits at most 10 seconds for a free one, and one statement may run at most 60 seconds (migrations have no limit). Anything else stops the start. |
| `QALAA_SECRET_KEY` | yes | none | The sealing key: base64 of exactly 32 random bytes. Every stored secret (SSH keys, registry and S3 credentials, webhook secrets) is encrypted with it. Prefer `QALAA_SECRET_KEY_FILE`. **Losing it makes those secrets and the backups unreadable. It cannot be recovered. Keep a copy apart from the panel.** |
| `QALAA_SECRET_KEY_FILE` | no | none | Path of a file that holds the key. Used only when `QALAA_SECRET_KEY` is not set. |
| `QALAA_SECRET_KEY_OLD` | no | none | Retired sealing keys, base64, separated by commas or spaces. They are only tried to open data after the current key fails; nothing is ever sealed with them. Keep a key here until the last backup made under it has expired. Prefer `QALAA_SECRET_KEY_OLD_FILE`. |
| `QALAA_SECRET_KEY_OLD_FILE` | no | none | Path of a file with the retired keys. Used only when `QALAA_SECRET_KEY_OLD` is not set. |
| `QALAA_LOG_FORMAT` | no | `text` | `text` (the usual lines) or `json` (one JSON object per line, for a log collector). Any other value stops the start with a message. |
| `QALAA_BIND` | no | `127.0.0.1:3000` | Address and port the panel listens on. Loopback by default: put a TLS reverse proxy in front of it before exposing it. |
| `QALAA_COOKIE_SECURE` | no | `true` | `Secure` flag on session cookies. Accepts `1`, `true`, `yes`, `0`, `false`, `no`, in any letter case and with spaces around. Unset or empty gives the default; any other value stops start up with a message that names the variable. `false` is refused unless `QALAA_BIND` is a loopback address. |
| `QALAA_TRUST_PROXY` | no | `false` | When `true`, the client IP (for rate limits and the audit log) is the right-most `X-Forwarded-For` entry across all header lines. Set it only when exactly one reverse proxy sits in front and always adds that header, otherwise clients can forge their address. Same value forms as above. |
| `QALAA_SESSION_IDLE_MINUTES` | no | `30` | Minutes without a request that end a session. A whole number from 5 to 120. Unset or empty gives the default; anything else (out of range, not a number) stops start up with a message that names the variable and the bounds. Applies to sessions that are already open the next time the panel starts. |
| `QALAA_SESSION_MAX_HOURS` | no | `12` | Hours after sign-in that end a session, however active. A whole number from 1 to 24. Same rules as above. |
| `QALAA_RECORDING_RETENTION_DAYS` | no | off | Days to keep terminal recordings. A whole number from 1 to 3650: an hourly cleanup deletes older recordings and keeps the session rows. Unset or empty keeps recordings until an Owner deletes them. Out of range or not a number stops start up. See [monitoring.md](monitoring.md). |
| `QALAA_SSH_KEY_PATH` | no | `/var/lib/qalaa/ssh/target_ed25519` | Where the panel's own SSH private key lives. Created with mode 600 the first time an Owner or Admin opens the key page. See [install.md](install.md). |
| `QALAA_SSH_KEY_PASSPHRASE_FILE` | no | none | Path of a file that holds the passphrase of the SSH private keys, for keys stored with one. The file is read when a connection opens the key, a trailing newline is dropped, and the start fails if the file is missing or empty. Keep it mode 600: a warning is logged when other users can read it. One passphrase serves every key the panel uses. A key that needs a passphrase when none is set, or a wrong one, shows a clear status on the server list. The passphrase never appears in a log, an audit row or an error. |
| `QALAA_BUILD_CONCURRENCY` | no | `2` | Builds that may run at once across apps, from 1 to 8. A value outside the range is clamped, and a value that is not a number falls back to 2. See [builds.md](builds.md). |
| `QALAA_SCANNER_IMAGE` | no | none | The image that scans an image for known vulnerabilities on the target server before a deploy, as `repo@sha256:...`. It must be pinned by digest: a tag stops the start. Unset means no scan can run, so an app whose rule is Block refuses every deploy. See [image-scanning.md](image-scanning.md). |
| `QALAA_DEMO` | no | `false` | Public read-only demo. Every write is refused on the server, no outgoing connection is opened, and no worker starts. Never set it on a panel that manages real servers. See [demo.md](demo.md). Same value forms as above. |
| `QALAA_UPDATE_URL` | no | the GitHub releases list of this project | Where the Settings, Panel update page reads the release list. Must be an `https` address; `off` turns the check off. Only this address is ever fetched. See [self-update.md](self-update.md). |
| `QALAA_UPDATE_DIR` | no | `/var/lib/qalaa/update` | Folder (absolute path) where the panel writes the update request and reads the result of the host script. The script reads the same variable. See [self-update.md](self-update.md). |
| `QALAA_UPDATE_RESULT_DIR` | no | `/var/lib/qalaa-update` | Folder (absolute path, owned by root) where the host script writes the result and the database backups of an update, and where the panel reads the result from. The script reads the same variable. See [self-update.md](self-update.md). |
| `QALAA_SMTP_URL` | no | none | SMTP server for email alerts, for example `smtps://user:PASSWORD@mail.example.com:465`. It holds a password: prefer `QALAA_SMTP_URL_FILE`. Alerts stay off unless this and `QALAA_ALERT_TO` are both set. With both set, the invite form also offers to email the invite link to the invited address. |
| `QALAA_SMTP_URL_FILE` | no | none | Path of a file that holds the SMTP URL. Used only when `QALAA_SMTP_URL` is not set. |
| `QALAA_ALERT_TO` | no | none | Alert recipients, separated by commas. |
| `QALAA_ALERT_FROM` | no | first recipient | Sender address of alert mail. |
| `QALAA_PUBLIC_URL` | no | none | Address of the panel, such as `https://qalaa.example.com`, used for the link inside alert mail. |
| `QALAA_ALERT_LANG` | no | `ar` | Language code of alert mail (one language per mail, such as `ar` or `en`). An unknown code means Arabic. Chat channels have their own language, set on the alerts page. |
| `RUST_LOG` | no | `info` | Log filter in the standard `tracing` syntax, for example `info` or `qalaa_web=debug`. |

## Logs

Every log line passes a filter before it is written: a `qlk_` token, a `sha256=` signature and the `user:password` part of a URL become `[redacted]`. Other lines are unchanged. The proxy has the same filter and the same `QALAA_LOG_FORMAT`.

With `QALAA_LOG_FORMAT=json` the panel writes lines like this (fields vary by event):

```json
{"timestamp":"2026-12-17T10:00:00.123456Z","level":"ERROR","fields":{"message":"deployment could not start","app":"6f0c...","deployment":"1b7e...","digest":"sha256:...","result":"Busy"},"target":"qalaa_web::web::deploy"}
```

and the proxy, which logs only errors unless `RUST_LOG` is set:

```json
{"timestamp":"2026-12-17T10:00:00.123456Z","level":"ERROR","fields":{"message":"acme order failed"},"target":"qalaa_proxy"}
```

## Rotating the sealing key

Rotate when the key may have been seen by someone it should not. The panel must be stopped while you do it. A rotation is refused while a panel is connected to the database, and so is a second panel on the same database. A running panel takes its lock again after a Postgres restart, and stops if another process got it first. Put the new key (base64 of 32 random bytes) in a file, and the current key in another file.

1. Stop the panel.
2. Check: `qalaa-web rotate-key --old-file /root/old.key --new-file /root/new.key --check`. It opens every sealed row, prints the count per table and column, and writes nothing. If any row does not open, it stops and names the table and column, never a value.
3. Rotate: the same command without `--check`. All sealed columns are re-sealed in one transaction. If any row fails, nothing is written. The command is safe to run again; rows already under the new key are counted as current. It writes the audit action `key.rotate` with counts per column and no key.
4. Set `QALAA_SECRET_KEY` (or the file) to the new key and put the old one in `QALAA_SECRET_KEY_OLD`.
5. Start the panel.
6. Keep the old key listed until the last backup made before the rotation has expired. A backup is readable only while the key it was sealed with is the current key or is listed in `QALAA_SECRET_KEY_OLD`. After that, remove it.

Rotation does not cover the SSH keys of the managed servers: the private keys stored in the panel are re-sealed, but the public keys on the servers stay as they are. Replace those separately (see issue 156).
## Connection limits

The panel keeps at most 1024 HTTP connections open; more wait in the listen queue. A client has 30 seconds to send the request headers (also the longest an idle connection is kept) and 5 minutes to send the body. These limits are fixed.

## Old history

The Owner chooses on Settings, Panel update, how many days deploy, build and server cleanup history is kept: 30 to 3650, or `0` to keep everything, which is the default. An hourly job deletes older rows and clears older logs, for good. It never removes what a rollback, the running version, an open approval or a job in progress needs, and it keeps the newest entry of each app and server.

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
| `QALAA_ACME_CA_ROOT` | no | none | Path of a PEM file with the single root certificate that the ACME directory is checked against, for a test CA such as Pebble (`scripts/acme-pebble.sh`). It replaces the built-in roots for the connection to the CA, so leave it unset in production. |
| `QALAA_ACME_TOS_AGREED` | no | `false` | Must be `1` or `true` to accept the certificate authority's subscriber agreement. Without it no certificate is requested. |
| `QALAA_LOG_FORMAT` | no | `text` | `text` or `json`, as for the panel. See [Logs](#logs). |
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
