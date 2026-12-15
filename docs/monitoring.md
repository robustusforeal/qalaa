# Monitoring, alerts and the container terminal

Phase 2c. The panel reads every managed server once a minute over SSH, keeps the numbers,
checks alert rules against them, and tells you by email and by a signed webhook. The Owner
can also open a recorded shell in a container.

There is no agent on the servers. Everything is pulled over the SSH connection the panel
already uses, which is slower than a push agent and simpler to trust.

```
every minute, per server, one SSH command (in parallel across servers)
  -> CPU (two samples one second apart), load, memory, disk per mount
  -> docker stats --no-stream, container state and restart count
  -> an HTTP health probe per running app (the same probe a deploy uses)
  -> the proxy's status file (certificate issue times)
  -> samples are stored; rules are checked; changes are sent
once an hour
  -> raw samples older than 48 hours become hourly rows; hourly rows older than 30 days go
```

A server that cannot be reached, or whose host key no longer matches, records
`server_up = 0` and nothing else. A server without Docker still reports CPU, memory and disks.

## What is measured

| Metric (for rules) | Per | Meaning |
|---|---|---|
| `cpu_pct`, `mem_pct` | server | Busy share of the CPU over one second, and memory not available |
| `disk_pct` | mount | Used share of each local file system |
| `container_cpu_pct`, `container_mem_pct` | container | From `docker stats` |
| `container_restarts_10m` | container | Restarts in the last ten minutes (the restart counter now, minus its lowest value in the window; a recreated container counts as none) |
| `container_oom` | container | 1 when Docker reports the container was killed for running out of memory (`State.OOMKilled`), else 0. Set a memory limit on the app page for this to be able to fire |
| `app_health_ok` | app | 1 if the app's health path answers, else 0 |
| `server_up` | server | 1 if the round could read the server, else 0 |
| `tls_days_left` | domain | Days until the certificate ends |

Also stored but not alertable: `load1`, `container_running`, `container_restart_count`.

`tls_days_left` is the certificate's issue time (from the proxy's `status.json`) plus 90 days,
not a date read from the certificate. That is right for the built-in ACME client. Revisit it if
certificates ever come from another CA.

The proxy's per-upstream status is not collected: the proxy does not keep one. A dead upstream
shows up as a failing `app_health_ok`.

## Retention

The `metrics` table has an index on `(target, at)`. Raw samples are kept 48 hours. Older ones
are rolled into `metrics_hourly` (average, maximum, count) in one transaction, on whole hours
only, so an hour is rolled once and never counted twice. Hourly rows are kept 30 days. Alert
history is kept 365 days. The sparklines on the overview use the raw rows of the last 3 hours.

## Alert rules

A rule is: a metric, `above` or `below` a limit, for N minutes, with a severity, a quiet time,
and a scope (everything, one server, or one app). These exist from the start:

| Rule | Severity | Quiet time |
|---|---|---|
| Disk above 85% | warning | 60 min |
| Memory above 90% for 5 min | warning | 30 min |
| CPU above 90% for 10 min | warning | 30 min |
| A container restarted more than 3 times in 10 min | critical | 15 min |
| A container was killed for running out of memory | critical | 15 min |
| An app's health check failing for 2 min | critical | 15 min |
| A server unreachable for 3 min | critical | 15 min |
| A TLS certificate with fewer than 14 days left | warning | 24 h |

How an alert behaves, for each rule and each target (each disk, container, app, server):

- It must stay past the limit for the whole duration before it fires.
- It fires **once**. While it stays firing, nothing more is sent.
- It **resolves** once, when the value is back inside the limit.
- After an alert, the same rule and target stay quiet until the quiet time is over. If the
  value is still past the limit then, the alert fires.
- A target that reports nothing in a round (an unreachable server) keeps its state: silence
  never resolves an alert.

Where each rule and target stands is stored in the database, so a restart of the panel
neither repeats an alert nor forgets how long a breach has lasted.

Failed backups, restore drills and audit exports keep their own email path from phase 2b (one
mail per target per 10 minutes). They now also go to the webhook, as `backup_failed`,
`drill_failed` or `audit_export_failed` events with severity `critical`.

Known limits: an alert whose target disappears (a removed container) or whose rule is
switched off while it is firing stays "firing" in the history. There is no maintenance
window yet.

## Channels

**Email** uses the existing settings (`QALAA_SMTP_URL`, `QALAA_ALERT_TO`, ...). A monitoring
mail names the metric, the target, the value, the limit and the severity, in Arabic and then
English, with a link to the history. It never holds logs or environment values.

**Webhook** is set by the Owner on the *Alerts* page. There is one webhook. Each delivery is
a `POST` of JSON:

```json
{"event":"firing","id":42,"metric":"disk_pct","severity":"warning",
 "target":"server:<id>/disk:/","label":"srv-1:/","value":91.2,"threshold":85.0,"at":1796825040}
```

`event` is `firing`, `resolved` or `test`. The headers are `X-Qalaa-Event`,
`X-Qalaa-Timestamp` (unix seconds) and `X-Qalaa-Signature`, which is `sha256=` and the hex
HMAC-SHA256, keyed with the webhook secret, of `<timestamp>.<raw body>`. A receiver should
recompute it, compare in constant time, and refuse a timestamp that is too old.

The signing secret is generated by the panel (32 random bytes), shown once when it is created
or rotated, and stored sealed with `QALAA_SECRET_KEY`. The address is never shown in full after
saving, because the path of a webhook address is often a token.

The address rules (checked when it is saved and again before **every** delivery, resolved
alerts included, because DNS changes):

- `https` only, no user name or password in it, no fragment.
- A host name or a public IP address. `localhost`, `*.local`, `*.internal`, `*.lan`,
  `*.localhost` and names whose last label is numeric (`127.1`, `0x7f.1`) are refused.
- Every address the name resolves to must be public. Loopback, private (10/8, 172.16/12,
  192.168/16, fc00::/7), link-local and metadata (169.254/16), CGNAT (100.64/10), documentation,
  multicast and reserved ranges are refused, and so are IPv4 addresses written inside IPv6.
- The connection goes to the addresses that were checked (not to a second lookup), redirects
  are not followed, proxies from the environment are ignored, and a delivery has a 10 second
  limit. An error never repeats the address.

What happened to each channel is written on the history row (`email:ok webhook:failed`) and in
the audit log (`alert.sent`, `alert.failed`).

## Pages

| Page | Who |
|---|---|
| Monitoring (`/monitoring`): per server the current values, small inline-SVG sparklines for CPU and memory over three hours, disks, certificates, containers and apps | everyone signed in |
| Alert rules (`/monitoring/rules`): list and editor | everyone reads; Owner and Admin change |
| Alert history (`/monitoring/history`) | everyone signed in |
| Alerts (`/alerts`): email state, test mail, the webhook | Owner |

A value older than three minutes is shown as `-`, not as current. The sparklines are drawn on
the server: no script and no chart library.

## The container terminal

Owner only. It runs `docker exec -it <container>` on an SSH channel with a PTY and shows it in
the browser through a WebSocket.

- **Who.** Every page (`/terminal`, the container list, the terminal, the recordings) and the
  WebSocket upgrade check the Owner role on the server. An Admin or a Viewer gets 403, and the
  refusal is audited. There is no way in from the browser alone.
- **Confirmation.** The Owner must have proved who they are within the last 5 minutes, by a
  code from the authenticator app or by the password. The pages show a confirmation form when
  that has lapsed; the upgrade and the recordings refuse. The time is kept on the session row
  and measured by the database.
- **Handshake.** The upgrade needs a same-origin `Origin` header (a missing one is refused,
  unlike a form post), and the session's CSRF token in the query string.
- **Limits.** Idle for 15 minutes (nothing typed) or 1 hour in total ends the session. Every
  30 seconds the panel checks that the browser session is still a full Owner session. At most
  4 terminals are open at once. A message is at most 64 KiB.
- **Names.** The container name must pass `valid_container` (letters, digits, `_ . -`) and is
  single-quoted. The shell command is fixed (`bash` if the image has it, else `sh`). Nothing
  typed into the terminal is ever part of a command line: it travels as bytes on the channel.
- **Recording.** Input and output are recorded as asciinema v2 (a header and one JSON event per
  line), sealed with the panel key (AES-256-GCM, bound to the session id) and written to the
  database every 10 seconds, so a crash loses seconds. A recording stops growing at 8 MiB and
  says so. A session the panel did not close (a restart) is marked `interrupted`.
- **Audit.** `terminal.reauth`, `terminal.start` (who, server, container, address),
  `terminal.end` (duration, reason, bytes) and `terminal.replay` (each time a recording is
  opened).
- **Replay.** *Recorded sessions* lists them. A replay plays the output in the same page, and
  the `.cast` file can be downloaded for the asciinema player. Opening a recording needs a
  recent confirmation too.
- **Banner.** Every terminal page says that the session is recorded and that what is typed is
  stored, including a password typed into a prompt that does not echo it.

### Why there is no xterm.js

The browser side (`crates/qalaa-web/assets/term.js`) is about 250 lines with no library. It
shows output in a `<pre>` with `textContent` (never HTML) and sends the keys. xterm.js would be
about 300 KB of minified code to vendor into an AGPL repository that cannot be reviewed line by
line, and the page would need a looser content security policy. The price is stated plainly:
it understands carriage return, backspace, erase and cursor moves, and drops colours. Programs
that redraw the whole screen (`vim`, `top`, `less`) do not display properly. Shells, `ls`, log
tails, database clients and one-off commands do. The terminal pages carry their own policy
(`script-src 'self'`, `connect-src 'self'`); every other page still allows no script at all.

### Known limits

- Closing the terminal ends the SSH connection, which ends the shell. A command started in it
  can keep running inside the container, as with any `docker exec`.
- The size is fixed at 100 by 30 at the start. The server accepts a resize message, the page
  does not send one yet.
- A recording sealed with the panel key is readable only while that key exists, like backups.
- Recordings are kept until you remove them from the database. There is no retention yet.

## Public status page

An opt-in page for visitors without a login. An Owner or Admin turns it on at `/status` (the
same permission as alert rules), picks a slug and a title, ticks the apps to show and types the
name visitors see for each. The page is then served at `/status/<slug>`.

What a visitor sees, per chosen app: the name you typed, the current state (operational,
outage, or no recent data), the uptime over the last 90 days, and up to 5 recent incidents with
UTC start and end times. Nothing else. There is no field for an app name, server name, host,
address, image, container, metric value, rule or error text in the data the page is built from,
and every value is HTML-escaped. The page has no form, link to the panel, script or cookie.

How it is measured:

- **State.** The newest `app_health_ok` sample. A sample older than 5 minutes, or none, shows
  as "no recent data", never as operational.
- **Uptime.** The monitor counts every health probe of a chosen app into one row per UTC day
  (`status_daily`, kept 90 days). Uptime is healthy probes over all probes, rounded down to
  two decimals. It starts counting when the app is chosen, and says "not enough data" until then.
  The metrics table cannot answer for 90 days: it keeps raw samples 48 hours and hourly rows 30 days.
- **Incidents.** Pairs of *firing* and *resolved* rows of the `app_health_ok` alert in the alert
  history. They exist only while an enabled rule watches `app_health_ok` for that app (the
  default rule does).

Protections for an endpoint anyone can call: it answers 404 for an unknown slug and for a page
that is switched off, with the same body; 60 requests per minute per client address, then 429
with `Retry-After`; `Cache-Control: public, max-age=30` so a cache in front absorbs a flood;
a content security policy that allows no script, `nosniff`, no framing and no referrer. Every
change to the page is an audit entry (`status.page_set`, with the slug and the chosen app ids).

Limits: one page per panel, and the rate limit is in memory, which is enough while the panel
runs as one instance.
