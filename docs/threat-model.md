# Threat model (first version)

Status: phase 0. To be reviewed before every major release.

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

| Threat | Mitigation | Phase 0 status |
|--------|------------|----------------|
| Man in the middle on SSH, or a server replaced by an attacker | Host key fingerprint is pinned when the server is added. Unknown or changed key is refused. No trust on first use. An empty pin is refused. | Implemented, unit tested |
| Tampering with or deleting audit rows | Database trigger rejects UPDATE, DELETE and TRUNCATE. The application role must also lack those privileges. Export to an immutable archive after one year. | Trigger implemented, tested against Postgres in CI |
| Secret leakage through logs, argv or error messages | `Secret` type redacts itself. Secrets come from environment or files, never argv. Redaction filter for logs. | Type implemented, filter planned |
| Account takeover | Mandatory 2FA for every role, session timeouts, rate limits, CSRF protection. | Planned (phase 1). The phase 0 page has no login and listens on loopback only. |
| Privilege escalation between roles | Server-side permission check in every handler, not in the UI. Fetch by id is scoped, answers 404 otherwise. | Role model implemented, enforcement planned |
| Abuse of the container terminal | Owner only. Every session is written to the audit log. | Planned (phase 2) |
| SSRF through user-supplied URLs (Git, webhooks) | https only, resolve DNS and refuse private, loopback, link-local and metadata ranges, manual redirects with re-checks, size and time caps. | Planned |
| Forged webhooks | HMAC signature verified before any action. | Planned |
| Destructive deploys (volume loss, silent rollback failures) | Deploy by digest. Volumes are never removed by a deploy. Deletion is a separate audited action with a backup first. | Planned |
| Migration breaks production | Mandatory dry-run inside a rolled-back transaction, with warnings for append-only triggers and long locks. | Planned |
| Proxy configuration silently lost after an upgrade | Config is versioned, compared with the running one, and drift raises a critical alert. | Planned |
| Vulnerable or malicious dependency | Dependency audit in CI, pinned versions via `Cargo.lock`, review of new dependencies. | Planned (audit step) |

## Known limits (stated honestly)

- The SSH account used by Qalaa can run Docker, which is close to root on that server. A compromised panel therefore means compromised servers. Mitigations: one key per server, least privilege, audit, 2FA.
- A compromised Owner can do serious damage. Defenses are 2FA, an external audit archive and least privilege, not a promise of absolute safety.
- Without an agent, monitoring is pull based over SSH and slower than push.
- The audit trigger can be dropped by a database superuser. The external archive is the second copy that covers this.
