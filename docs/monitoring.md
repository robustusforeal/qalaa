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
  -> a health probe per running app (the same HTTP probe a deploy uses, or "is it running"),
     ten at a time, with no new ones after 90 seconds
  -> the proxy's status file (certificate issue times)
  -> samples are stored; rules are checked; changes are sent
once an hour
  -> raw samples older than 48 hours become hourly rows; hourly rows older than 30 days go
```

A server that cannot be reached, or whose host key no longer matches, records
`server_up = 0` and nothing else. A server without Docker still reports CPU, memory and disks.

Each server is stored and checked as soon as it answers, so a slow one holds back no other. A
server still being read when the next round starts is left out of that round.

## What is measured

| Metric (for rules) | Per | Meaning |
|---|---|---|
| `cpu_pct`, `mem_pct` | server | Busy share of the CPU over one second, and memory not available |
| `disk_pct` | mount | Used share of each local file system |
| `inode_pct` | mount | Used share of the inodes of each local file system (`df -i`, same mounts as `disk_pct`). A mount that reports no inode counts, such as some network disks, is skipped |
| `load_per_core` | server | The one-minute load average (`/proc/loadavg`) divided by the core count (`nproc`). Around 1 means every core is busy. A missing or odd file, or no core count, gives no sample, never zero |
| `container_cpu_pct`, `container_mem_pct` | container | From `docker stats` |
| `container_restarts_10m` | container | Restarts in the last ten minutes (the restart counter now, minus its lowest value in the window; a recreated container counts as none) |
| `container_running` | container | 1 while Docker reports the container running, else 0. Watched for `qalaa-proxy`, `qalaa-proxy-net` and the current container of each app only. A removed container is not reported; when a deploy replaces a container, the alert on the old one ends |
| `container_oom` | container | 1 when Docker reports the container was killed for running out of memory (`State.OOMKilled`), else 0. Set a memory limit on the app page for this to be able to fire |
| `app_health_ok` | app | 1 if the app's health path answers, else 0. For a managed database or an app with health checks off: 1 while its container runs |
| `server_up` | server | 1 if the round could read the server, else 0 |
| `tls_days_left` | domain | Days until the certificate ends |

Also stored but not alertable: `load1`, `container_restart_count`.

`tls_days_left` is the certificate's issue time (from the proxy's `status.json`) plus 90 days,
not a date read from the certificate. That is right for the built-in ACME client. Revisit it if
certificates ever come from another CA.

The proxy's per-upstream status is not collected: the proxy does not keep one. A dead upstream
shows up as a failing `app_health_ok`.

The same samples are served to Prometheus at `GET /metrics` with a bearer API token. See [api.md](api.md#metrics-for-prometheus). The page lists server and app names, so keep the token private; a token limited to some apps cannot read it.
## Retention

The `metrics` table has an index on `(target, at)`. Raw samples are kept 48 hours. Older ones
are rolled into `metrics_hourly` (average, maximum, count) in one transaction, on whole hours
only, so an hour is rolled once and never counted twice. Hourly rows are kept 30 days. Alert
history is kept 365 days. The sparklines on the overview use the raw rows of the last 3 hours.

## Resource use per app

**Monitoring > Use by app** ranks the apps of each server by their average CPU and memory over
the last 24 hours, heaviest first. **Resource use of this app** on an app's page (also reached
from the ranking) draws the app's CPU and memory for a **day**, a **week** or a **month**, with
the average and the highest value of the period.

A container's name changes with every deployment, so each round also files the numbers of an
app's current container under the app itself (`app_cpu_pct`, `app_mem_pct`). One history then
runs across deployments, and it is kept by the retention above: raw rows for 48 hours, then
hourly averages for 30 days. Nothing more is stored, so the database does not grow beyond the
numbers the monitor already kept.

- The day chart uses 10 minute points, the week 1 hour, the month 4 hours: at most 180 points
  per chart, so a month loads as fast as a day.
- A stretch where nothing was sampled (the server was unreachable, the container was stopped, the
  panel was down) has no line at all. It is never drawn as zero use.
- CPU is `docker stats` as it prints it: 100% is one core, so a container may pass 100% and the
  axis grows to fit.
- Disk and network use per app are not recorded. `docker stats` prints them only as running
  totals since the container started, which restart with every deployment.
- Everyone who can open Monitoring can read these pages.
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
| The proxy or an app's container stopped for 2 min (metric `container_running`) | critical | 15 min |
| An app's health check failing for 2 min | critical | 15 min |
| A server unreachable for 3 min | critical | 15 min |
| A TLS certificate with fewer than 14 days left | warning | 24 h |
| A scheduled job run failed (metric `job_ok`) | warning | 10 min |
| A server security check turned from pass to warning (metric `security_ok`) | warning | 60 min |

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
`drill_failed` or `audit_export_failed` events with severity `critical`. A failed or interrupted
restore sends `restore_failed` the same way, with no 10 minute limit on its mail.
A failed deployment, rollback, build or automatic rollback is sent there too (`deploy_failed`,
`rollback_failed`, `build_failed`, `auto_rollback`). Each of these events carries its cause,
with secrets blanked, in `detail`. The webhook and chat channels get every failure: the 10
minute limit is on the mail only.

A firing alert also ends, with a `resolved` row and a notice that says why, when its rule
is switched off or deleted, when its server or app is removed, or when a reading of a server
that answered no longer has its container, mount or certificate (a deployment replaces the
container, for example). A server that does not answer ends nothing, and neither does a list
that could not be read whole (`docker` or `df` failed, or more than 300 entries).

**Muting.** The Owner or Admin can mute a server or an app on the Monitoring page for 30
minutes to 24 hours. A server's mute covers its disks, containers, certificates and apps. A
muted alert is written to the history with the delivery `muted` and sent to no channel or
webhook. If it is still firing when the mute ends, it is sent then. The end of an alert that
was sent is sent too. An app in maintenance mode is muted the same way for `app_health_ok` and
`container_running`. Failed jobs, security checks, deployments and backups are never muted.
Muting and unmuting are audited.

If the monitor makes no progress for five minutes, the Monitoring page says so, and
`GET /metrics` gives the age as `qalaa_monitor_last_round_age_seconds`. It watches the loop, not
the servers: a reading that could not be taken still counts (the `server_up` rule reports
that), and so does a round with no servers. A round that panics does
not end the loop. `/healthz` does not look at the monitor, so it keeps passing when the monitor
has stopped: a stopped monitor cannot report itself, and you need an alert outside the panel on
that metric (for example `qalaa_monitor_last_round_age_seconds > 300`, and one for the metric
being absent).

## Channels

**Email** uses the existing settings (`QALAA_SMTP_URL`, `QALAA_ALERT_TO`, ...). A monitoring
mail names the metric, the target, the value, the limit and the severity, in Arabic and then
English, with a link to the history. It never holds logs or environment values.

**ntfy** pushes the alert to a topic on an ntfy server, public or self-hosted. The topic URL
(`https://<server>/<topic>`, one path segment of letters, digits, `_` and `-`) is the secret:
anyone who knows it can read and publish, so it is stored sealed, never shown again after
saving, and never written to a log or an error. The panel publishes as JSON to the server root
(`{"topic","title","message"}`). The address rules below apply to it exactly as they do to the
webhook, and the check runs again before every delivery.

**Delivery.** A notice is stored before it is sent, once per channel. A send that gets no
answer, `408`, `425`, `429` or a `5xx` is tried again after 30 seconds and after 5 minutes,
also across a panel restart, and a channel that already got the notice is not sent it again. A
"resolved" waits for its "firing". What was given up on is listed on the *Alerts* page for a
week. A notice still unsent after a day is given up on. The mail of a failed deployment,
backup, drill or export is still sent once.

**Webhook** is set by the Owner on the *Alerts* page. There is one webhook. Each delivery is
a `POST` of JSON:

```json
{"event":"firing","id":42,"metric":"disk_pct","severity":"warning",
 "target":"server:<id>/disk:/","label":"srv-1:/","value":91.2,"threshold":85.0,"at":1796825040,"detail":""}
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
  `terminal.end` (duration, reason, bytes), `terminal.replay` (each time a recording is
  opened), `terminal.recording_delete` (an Owner deleted one) and `terminal.recordings_expire`
  (the retention cleanup, with the count).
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
- A recording may hold typed secrets, so it should not live forever. The Owner can delete one recording from *Recorded sessions* (the same confirmation as opening it; a session that is still open cannot be deleted from). Setting `QALAA_RECORDING_RETENTION_DAYS` (1 to 3650, see [configuration.md](configuration.md)) makes the panel delete the recordings of sessions that ended longer ago than that. Without the setting recordings are kept until an Owner deletes them. Either way the session row stays (who, where, when, bytes) and the list says "recording deleted". The cleanup runs hourly with the other retention jobs and leaves one `terminal.recordings_expire` audit row when it deletes something.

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

- **Unreachable server.** When a server cannot be read two rounds in a row, each app of it that
  is on the page counts a failed probe every round until the server answers again: it shows as
  an outage, lowers the uptime and fires its health alert. One lost round counts nothing. These
  probes are not stored as samples, so automatic rollback does not act on them.
- **State.** The newest `app_health_ok` sample. A sample older than 5 minutes, or none, shows
  as "no recent data", never as operational.
- **Uptime.** The monitor counts every health probe of a chosen app into one row per UTC day
  (`status_daily`, kept 90 days). Uptime is healthy probes over all probes, rounded down to
  two decimals. It starts counting when the app is chosen, and says "not enough data" until then.
  The metrics table cannot answer for 90 days: it keeps raw samples 48 hours and hourly rows 30 days.
- **Incidents.** Pairs of *firing* and *resolved* rows of the `app_health_ok` alert in the alert
  history. They exist only while an enabled rule watches `app_health_ok` for that app (the
  default rule does).

**JSON.** `/status/<slug>.json` is the same data for scripts and badges:
`{"title":"...","state":"up|down|unknown","monitors":[{"name":"...","state":"up|down|unknown"}]}`.
`state` is the worst of the monitors (down, then unknown, then up; no monitors is unknown).
It holds only what the HTML page shows by name and state: no ids, host names, counts, uptime
or incidents. An unknown slug or a switched off page answers the same 404 as the page, and the
rate limit, `Cache-Control: public, max-age=30` and security headers are the same. CORS is
off: no `Access-Control-Allow-Origin` header is sent, so a browser on another site cannot read it.

Protections for an endpoint anyone can call: it answers 404 for an unknown slug and for a page
that is switched off, with the same body; 60 requests per minute per client address, then 429
with `Retry-After`; `Cache-Control: public, max-age=30` so a cache in front absorbs a flood;
a content security policy that allows no script, `nosniff`, no framing and no referrer. Every
change to the page is an audit entry (`status.page_set`, with the slug and the chosen app ids).

Limits: one page per panel, and the rate limit is in memory, which is enough while the panel
runs as one instance.

## Scheduled jobs of an app

Section "Scheduled jobs" on an app's page, for the Owner and Admins only (a command may hold
a secret and its output may print one, like logs). A job is a name, a five-field cron
expression, a time zone and a command.

- **Cron.** Minute, hour, day of month, month, day of week; numbers, `*`, ranges, lists and
  `/step`. Names (`mon`) and `@daily` are refused. When both day fields are restricted a day
  matches if either does. An expression that never matches (`0 0 31 2 *`) is refused. The next
  run time is shown in the list. The time zone is `UTC` or a fixed offset such as `+03:30`,
  so there is no daylight saving change (no zone database is bundled).
- **Where it runs.** `docker exec <current container> sh -c '<command>'`, the command being one
  quoted argument. Nothing in it can reach the host shell. An app with no current container
  records a failed run ("no running container").
- **No overlap.** A unique index allows one waiting or running run per job. A schedule slot
  that finds the previous run still going is skipped (logged), and "Run now" is refused with a
  message. A run longer than one hour is given up on; the process inside the container may
  still be running, so the job is **switched off** (code "timed out") until a person enables
  it again. A run cut short by a panel restart raises the same failure alert as any other.
- **Deploys.** A deploy switches the traffic first, then waits up to 10 minutes for runs
  still going in the old container before it stops it. A run cut off then fails with "a deploy
  stopped the job". A gradual rollout does not wait when it is promoted.
- **Results.** The last 64 KiB of output (stdout and stderr together) and the exit code of
  the latest 20 runs are kept. The page shows the latest five per job.
- **Alerts.** After each run the metric `job_ok` (1 or 0) goes through the alert rules and
  channels above, per job.
- **Audit.** `job.add`, `job.toggle`, `job.delete`, `job.run` (button) and `job.finish`
  (every run, with the exit code). The command text is never written to the audit log, only
  its length.

## Docker disk cleanup

Page "Disk cleanup" per server (link in the servers list). Looking is read-only; "Clean now"
and the schedule need Owner or Admin.

- **What is shown.** Disk use of `/`, Docker's own table (`docker system df`), what Clean now
  would remove, and the unused volumes by name.
- **What is removed**, by explicit id chosen in the panel (images by `sha256:` id, never by tag, which can move), never by a Docker
  filter. Right before images are deleted the plan is made again from a new inventory and the
  database as it is then, and only what both plans agree on is removed (the rest is skipped): images no container uses, older than a day, that are untagged leftovers or an old
  version of an app Qalaa manages on that server; stopped containers older than a day that
  Qalaa did not start; build cache older than a day.
- **What is never removed.** An image any container uses (running or stopped), the pinned
  digest of each app and the newest 50 successfully deployed digests of each app (as many as a
  rollback request accepts), anything younger than a day, images of other projects (a database image
  you pulled), managed containers, the current container of any app (adopted ones carry no
  label), and **volumes**. Repository names are compared the way Docker lists them
  (`docker.io/library/nginx` is `nginx`). Docker's `rm` and `rmi` run without
  `-f` and `-v`, so Docker refuses an image or container still in use.
- **Schedule.** Off, daily or weekly (Sunday), at an hour in UTC.
- **Audit and log.** Each cleanup is audited (`cleanup.run` for the button, `cleanup.finish`
  for every run) with the space freed, the images and containers removed. The same numbers
  are in the "Past cleanups" table. Freed space is the drop of the Docker total
  (images, containers, volumes, cache) reported by `docker system df` before and after.
- **Disk alert.** The existing rule "disk above 85%" (`disk_pct`) sends the alert through
  the channels above. The cleanup page shows its threshold, or says that no rule is enabled.

## Security and updates checks

Page "Security" per server. Every check is read-only and runs as the panel's SSH user; the
page never changes the server and each warning says what to do by hand. Checks run on
demand ("Check now", Owner or Admin) and every 6 hours.

| Check | Pass when | Needs |
|---|---|---|
| Pending security updates | no `Inst` line from a security archive in `apt-get -s upgrade` | Debian or Ubuntu, a recent `apt-get update` |
| Reboot required | no `/var/run/reboot-required`, and `needrestart` (if installed and allowed) does not report a waiting kernel | Debian or Ubuntu |
| Firewall active | `ufw status` says active, or the `firewalld` or `nftables` service is active (the `ufw` service alone proves nothing: it stays active after `ufw disable`) | `systemctl`, and `ufw status` rights for ufw |
| Ports open to the network | every non-loopback listener from `ss -ltnH` is 22, 80, 443 or the server's SSH port | `ss` |
| SSH password login | `PasswordAuthentication no` in `sshd -T` and no `Match` block in the config | `sshd -T` or `sudo -n sshd -T` |
| SSH root login | `PermitRootLogin` is `no`, `prohibit-password` or `forced-commands-only` | same |
| Docker version | engine major version at least 28 | access to the Docker socket |

A check that cannot run (not Debian, no permission, command missing) is shown as **unknown**,
never as pass, with the reason. SSH options come only from `sshd -T`; the config files are not guessed at. A `Match` block
makes a pass unknown, because `sshd -T` does not expand it. An output cut at 2000 lines is
unknown, never pass. A firewall at the hosting provider cannot be seen from inside the server.

The alert goes through the existing rules and channels, per check: the metric `security_ok`
is sent as 1 when a check passes and 0 while it warns. The failing value is sent again at every check while the warning lasts, so nothing hangs on a one-off hand-off: a restart, a rule-read error or a failed alert-history write delays the alert to the next check (at most 6 hours) and raises it then only if the warning is still present (a restart while a notice is being sent can also drop that notice); and a rule with a duration can see that the warning lasted. An unknown check sends nothing. An alert fires once and resolves
when the check passes again. A warning is reported at every check (the rule engine sends one alert while it lasts), so it also alerts on the first run and a rule with a duration can see that it lasted. Audit: `security.run` (button) and
`security.finish` (every run, with the number of warnings).

## Certificates: the ACME path is tested in CI

The `tls_days_left` metric and the cert column rely on the proxy's own ACME loop, so CI runs that loop for real. The `acme-pebble` job in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) starts [Pebble](https://github.com/letsencrypt/pebble) (a small test CA) and its test DNS from images pinned by digest, then runs `scripts/acme-pebble.sh` against a debug build of `qalaa-proxy` with `QALAA_ACME_DIRECTORY` set to Pebble, `QALAA_ACME_CA_ROOT` set to Pebble's root and `QALAA_ACME_TOS_AGREED=1`, and one route. The job fails unless:

- `status.json` reports the host `valid` with an issue and an expiry time (within 120 seconds);
- `certs/<host>/fullchain.pem` exists and `privkey.pem` has mode 600;
- an HTTPS connection with that SNI is served exactly that certificate (within 30 seconds);
- after one more pass of the loop (it wakes every 30 seconds) the certificate file is unchanged and the log shows one order only.

The whole job is limited to 15 minutes. To run it by hand, start Pebble the way the job does, then `cargo build -p qalaa-proxy` and `sh scripts/acme-pebble.sh target/debug/qalaa-proxy /path/to/pebble.minica.pem`. It binds `127.0.0.1:5002` and `127.0.0.1:8443`. Raise the pinned digests together with a Pebble release. `QALAA_ACME_CA_ROOT` exists for this test and is not meant for production.