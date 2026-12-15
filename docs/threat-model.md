# Threat model (first version)

Status: phase 1a (authentication and server onboarding). To be reviewed before every major release.

## Assets

1. Control over managed servers (the SSH key and Docker access).
2. Application secrets and environment variables.
3. The audit log (integrity).
4. User accounts, sessions and second factors.
5. Database backups.

## Actors

- Anonymous internet user.
- Authenticated Viewer or Admin acting beyond their role.
- A compromised Owner account.
- A compromised managed server.
- A network attacker between the panel and a managed server.
- A malicious contributor or dependency.

## Trust boundaries

Browser to panel (HTTPS). Panel to Postgres. Panel to managed server (SSH). Panel to Git provider webhooks and registry. Panel to backup storage.

## Threats and mitigations

| Threat | Mitigation | Status |
|--------|------------|----------------|
| Man in the middle on SSH, or a server replaced by an attacker | Host key fingerprint is shown to the operator, confirmed and re-checked, then pinned when the server is added. Unknown or changed key is refused. No trust on first use. An empty pin is refused. | Implemented, unit tested (including the connect handler) |
| Tampering with or deleting audit rows | Database trigger rejects UPDATE, DELETE and TRUNCATE. The application role must also lack those privileges. Daily export to the backup store as a hash-chained, encrypted file (each header holds the previous file's hash). After one year rows leave the database only through `audit_prune_exported`, the single delete path, which refuses anything not inside a verified export and writes its own audit row. Immutability of the archive needs Object Lock or versioning on the bucket. | Trigger, export chain and prune implemented; chain and prune tested, Object Lock depends on the bucket (docs/backups.md) |
| Secret leakage through logs, argv or error messages | `Secret` type redacts itself. Secrets come from environment or files, never argv. Redaction filter for logs. | Type implemented, filter planned |
| Account takeover by guessing | Argon2id password hashes (12 to 256 characters). Failed logins are limited per account and per client IP (5 and 20 per 15 minutes) and fail closed. A wrong password, an unknown user and a wrong second factor all show the same message, and an unknown user still pays the hashing cost. | Implemented, unit and database tested |
| Account takeover with a stolen password | Two-factor (TOTP) is mandatory for every role. A session that passed only the password can reach nothing but the enrol or verify page. A TOTP time step is accepted once (atomic replay guard). Ten one-time recovery codes are stored as SHA-256 of 80-bit random values. | Implemented, tested |
| TOTP secret theft from the database | The secret is encrypted with AES-256-GCM, random nonce, the user id bound as associated data. The key comes from `QALAA_SECRET_KEY` or `QALAA_SECRET_KEY_FILE`, never argv. Losing the key means users must re-enrol. | Implemented, unit tested |
| Session theft or fixation | Server-side sessions. The id is 256 random bits, only its SHA-256 is stored. Cookie is HttpOnly, SameSite=Strict and Secure (off only when the bind address is loopback, enforced at startup). Idle timeout 30 minutes, absolute timeout 12 hours. A new id is issued at every privilege change, logout deletes the row, a role change ends that user's sessions. | Implemented, tested |
| CSRF | One middleware checks every state-changing request: a per-session token (double-submit cookie before login), a same-origin check on `Origin` and `Sec-Fetch-Site`, and a body size cap. No token means 403. Pages are sent with `no-store`, a strict CSP and `frame-ancestors none`. | Implemented, tested |
| Hijacking first-run setup | `/setup` needs a one-time token printed to the server log at startup and stored only as a hash. It is deleted when the Owner is created, and `/setup` answers 404 once any user exists. Creation is serialized by a table lock and a unique index allows one Owner only. | Implemented, database tested |
| Invite abuse | Invite links are 256-bit random, stored as a hash, expire (72 hours) and are consumed in the same transaction that creates the user. Unknown, expired and used links give one identical answer. Failures are limited per IP. Only the Owner can invite, and only Admin or Viewer. | Implemented, database tested |
| Privilege escalation between roles | Every handler checks the session and then `policy::require`, deny by default. Viewer is read-only, only Owner manages users, Admin and Owner manage servers. Refusals are audited. Fetch by id answers 404 when absent. | Implemented, tested (database-free tests included) |
| SSRF or a wrong host through the add-server form | The panel only connects to a host that an Owner or Admin typed. Host, port, user and key path are validated. The fingerprint is shown, the operator confirms, and it is re-checked at save time. No data is sent before the key is pinned. | Implemented, tested |
| Leak of an app's env vars or secrets through the panel | Values are sealed with AES-256-GCM, bound to the app id, and edited under a row lock. The page lists names, a "set" marker and the change time, never a value. Audit rows carry the name only. Deploy errors and logs have every value replaced before they are stored or mailed. Values reach the server only through the mode 600 env file. A change takes effect on the next deploy. | Implemented, unit and database tested |
| Alert mail used to leak data or flood the inbox | SMTP settings come only from environment variables (never the database or UI), and the test button is Owner only. The mail has the app, server, digest, error code and a one-line redacted summary, no logs and no env. One mail per app per 10 minutes. Sending runs apart from the deploy, and a failure is logged and audited. The SMTP URL is never logged or shown. | Implemented, unit tested |
| Rollback to a digest that never worked | The digest comes from a saved successful deployment of the same app, never from the request, and it must differ from the running one. Same per-app exclusion and idempotency key as a deploy. | Implemented, unit and database tested |
| Backup contents read from the store, or backup storage keys leaked | Every backup and audit file is encrypted in the panel (AES-256-GCM frames bound to the backup id) before upload, so the bucket holds no plaintext. The store keys are sealed in the database and never shown. Download of a decrypted backup is Owner only and audited. The store endpoint must be HTTPS, is checked against the forbidden-address list, pinned after one lookup, and redirects are refused. Losing the panel key makes backups unreadable. | Implemented, unit tested |
| Backup commands abused to run shell or leak a password | Every name passes a strict allow-list and is single-quoted. A MySQL password is read inside the container from a named variable and no value is sent. The restore drill runs without network, port or password and is always removed. | Implemented, unit tested |
| Abuse of the container terminal | Owner only, checked on every page and again on the WebSocket upgrade, which also needs the session's CSRF token and a same-origin `Origin`. A recent confirmation (second-factor code or password, at most 5 minutes old) is required for the pages, the upgrade and the recordings. At most 4 sessions at once, 15 minutes idle and 1 hour in total, and the session ends if the browser session is revoked. The container name passes the same allow-list as every other command and is quoted. Every session is recorded (input and output), sealed with the panel key and audited at start and end. The page carries a recording banner. | Implemented, unit and database tested (guards, recording, re-authentication); the live SSH shell and the browser script not run in tests |
| Typed secrets end up in a recording | The recording holds what was typed, including a password typed into a shell prompt that does not echo it. It is sealed (AES-256-GCM, bound to the session id), only the Owner can open it, after a recent confirmation, and each open is audited. The banner says so. | Implemented; the exposure is by design, see docs/monitoring.md |
| SSRF through the alert webhook | The address is https only, with no user info, a strict host alphabet (no numeric last label, so `127.1` and `0x7f.1` cannot slip through), and no `localhost`, `.local` or `.internal` names. The name is resolved and every answer must be a public address (loopback, private, link-local, metadata, CGNAT, documentation, multicast and mapped IPv4 forms are refused). The check runs at save time and again before every delivery, firing and resolved alike. The connection goes to the checked addresses, redirects and proxies are off, and errors never repeat the address. | Implemented, unit tested (including a name that resolves to a private address) |
| Forged or replayed alert webhook deliveries | Each delivery is JSON signed with HMAC-SHA256 over `<timestamp>.<body>` using a secret that is generated by the panel, shown once and stored sealed. The timestamp is sent so a receiver can refuse old deliveries. | Implemented, unit tested |
| Scheduled job or cleanup used to run shell on the host or remove the wrong thing | A job command is validated (no NUL or control characters, at most 4000 bytes) and passed as one single-quoted argument to `sh -c` inside the app's container, never to the host shell, and only Owner and Admin can manage jobs or read their output. The command text never reaches the audit log. Cleanup removes only explicit ids and references chosen by a pure, tested planner: no image a container uses, none kept for rollback, no volume, nothing younger than a day, and Docker is never told to force. Every reference is re-validated and quoted before it is sent. The security checks are constant read-only scripts. | Implemented, unit tested (planner, parsers, command builders); the SSH calls not run against a live server |
| SSRF through user-supplied URLs (Git) | https only, resolve DNS and refuse private, loopback, link-local and metadata ranges, manual redirects with re-checks, size and time caps. | Planned |
| Forged, replayed or flooded webhooks | The HMAC-SHA256 signature (`X-Hub-Signature-256`) is checked in constant time before any other work, with the per-app secret sealed in the database. A repeated delivery id queues nothing (unique key). Bad signatures are audited and limited per address, at most 5 builds wait per app, and a push to another branch or a branch deletion builds nothing. | Implemented, unit and database tested |
| Build steps leak secrets or run wild on the builder | The deploy key and registry login travel on stdin, never in a script or argv, and live in a mode 600 file or a private Docker config on the builder's tmpfs, removed by a trap and a final cleanup. Check steps run in the pushed image with no network, no capabilities and no environment. The log is capped and blanks known secret values. Every value in a command is a validated type and single-quoted. The builder still runs Docker on repository code, so it should be a dedicated server for code you do not trust. | Implemented, unit tested (scripts and state machine), builder steps not yet run against a live server |
| Destructive deploys (volume loss, silent rollback failures) | Deploy by digest. Volumes are never removed by a deploy. Deletion is a separate audited action with a backup first. | Planned |
| Migration breaks production | Mandatory dry-run inside a rolled-back transaction, with warnings for append-only triggers and long locks. | Planned for the panel's own database |
| An app's migration breaks its database | The optional migration command runs against a throwaway Postgres on an internal Docker network (no route out, no published port), empty or restored from the latest dump, and a failure blocks the promote. The live database is never contacted. It cannot show the duration on large data. | Implemented, unit tested (scripts and state machine) |
| Proxy configuration silently lost after an upgrade | Config is versioned, compared with the running one, and drift raises a critical alert. | Planned |
| Vulnerable or malicious dependency | Dependency audit in CI, pinned versions via `Cargo.lock`, review of new dependencies. | Planned (audit step) |

## Known limits (stated honestly)

- The SSH account used by Qalaa can run Docker, which is close to root on that server. A compromised panel therefore means compromised servers. Mitigations: one key per server, least privilege, audit, 2FA.
- A compromised Owner can do serious damage. Defenses are 2FA, an external audit archive and least privilege, not a promise of absolute safety.
- Without an agent, monitoring is pull based over SSH and slower than push.
- The login limiter lives in memory: a restart resets the counters, and a second panel instance would not share them. Move it to the database before running more than one instance.
- The one-time setup token is the single secret written to the log on purpose. Anyone who can read the server log during first run can create the Owner, so create it right after the first start.
- A failed audit write is logged but does not undo a completed action. Audit rows for refused or failed requests are written best effort.
- The invite link is shown to the Owner and travels outside Qalaa (no email yet). Treat it like a password until it is used.
- SSH private keys are referenced by a file path on the panel host and are not stored in the database. Passphrase-protected keys are not supported yet.
- The audit trigger can be dropped by a database superuser. The external archive is the second copy that covers this.
