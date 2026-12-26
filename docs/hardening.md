# Hardening checklist

Do these steps before you let other people use the panel. "Required" means the panel is unsafe without it. "Recommended" means the risk is real but the panel works without it. The reasons are in [threat-model.md](threat-model.md).

Qalaa has no agent, so the panel host holds the keys to your servers. Protect it first.

## The panel host

| Item | Level | How | More |
|------|-------|-----|------|
| Serve the panel over HTTPS | Required | Keep `QALAA_BIND` on loopback and put a TLS reverse proxy in front. Set `QALAA_PUBLIC_URL`. Keep `QALAA_COOKIE_SECURE` at its default (`true`): it is refused as `false` unless the bind address is loopback. | [install.md](install.md#put-the-panel-behind-https) |
| Set `QALAA_TRUST_PROXY=true` only when exactly one reverse proxy sits in front | Required | Otherwise clients can forge the address that rate limits and the audit log use. Leave it `false` when nothing sits in front. | [configuration.md](configuration.md) |
| Create the Owner right after the first start | Required | The setup token is printed in the log on first run. Anyone who can read the log before the Owner exists can take the panel. | [install.md](install.md), [threat-model.md](threat-model.md) |
| Keep secrets in files | Recommended | Use `QALAA_DATABASE_URL_FILE`, `QALAA_SECRET_KEY_FILE`, `QALAA_SMTP_URL_FILE` with mode 600 and root ownership, instead of the process environment. | [configuration.md](configuration.md) |
| Keep a separate copy of `QALAA_SECRET_KEY` | Required | The key cannot be recovered. Store a copy outside the panel host, for example in a password manager. Without it, stored secrets and backups cannot be opened. | [install.md](install.md#back-up-the-key), [troubleshooting.md](troubleshooting.md#the-secret-key-is-lost) |
| Protect the SSH key file | Required | `QALAA_SSH_KEY_PATH` is created with mode 600. Do not copy it into backups of the host that other people can read. If the key has a passphrase, the passphrase file must be mode 600. | [configuration.md](configuration.md), [threat-model.md](threat-model.md) |
| Run one panel instance | Recommended | The login limiter is in memory and the schedulers live in the process. | [threat-model.md](threat-model.md) |
| Never set `QALAA_DEMO` on a real panel | Required | Demo mode refuses writes and is meant for a public sample. | [demo.md](demo.md) |
| Rotate the panel SSH key from time to time | Recommended | Use **Rotate the panel key** on the key page. It keeps the old key until you switch. | [install.md](install.md#rotating-the-key) |

## The database

| Item | Level | How | More |
|------|-------|-----|------|
| A database role without `UPDATE` and `DELETE` on `audit_log` | Required | Not the default: the panel runs as whatever role `QALAA_DATABASE_URL` names. Follow [the steps below](#a-restricted-database-role). | [backups.md](backups.md#audit-export-and-retention), [threat-model.md](threat-model.md) |
| Do not expose Postgres to the network | Required | Listen on loopback or a private network, and allow only the panel host. | [ports.md](ports.md) |
| Back up the panel's own database | Recommended | The dump and `QALAA_SECRET_KEY` belong together. | [backups.md](backups.md#the-panels-own-database) |

### A restricted database role

The trigger on `audit_log` rejects changes, but the owner of the table can drop it. To close that:

1. Start the panel once with its current URL (the owner of the tables), so the schema exists.
2. Edit the password in [`sql/restricted-role.sql`](sql/restricted-role.sql) and run it as that owner: `psql "$OWNER_URL" -f restricted-role.sql`.
3. Put the owner URL in `QALAA_MIGRATE_DATABASE_URL_FILE` and the `qalaa_app` URL in `QALAA_DATABASE_URL_FILE`, then restart.

If you ran the script with an earlier version, the upgrade narrows that role's rights on the export records by itself.

The panel process can read both files, so this protects against SQL run through the panel's connection, not against someone who controls the panel host. A test runs the SQL file and checks that the role cannot change audit rows, rewrite export records or drop the trigger.

## Managed servers

| Item | Level | How | More |
|------|-------|-----|------|
| A dedicated SSH user per server | Required | Do not reuse a personal account. The user needs Docker access only. Docker access is close to root, so this is the account to protect. | [install.md](install.md#add-a-server), [what-runs-on-your-servers.md](what-runs-on-your-servers.md) |
| A separate panel key per environment | Recommended | One key for production and another for test servers, so one leak does not reach both. Rotate when a person who knew the key leaves. | [install.md](install.md#rotating-the-key) |
| Pin the host key and look at the fingerprint | Required | Confirm the fingerprint shown when you add a server. Never confirm a key you cannot explain. | [troubleshooting.md](troubleshooting.md#host-key-does-not-match-the-pinned-one) |
| A firewall that allows SSH from the panel host only | Required | Inbound 22 from the panel host, and 80 and 443 only on servers that host domains. | [ports.md](ports.md) |
| Turn off SSH password login and root login | Recommended | The Security page of a server checks both and the firewall, open ports, pending updates, reboots and the Docker version. It only reads. | [what-runs-on-your-servers.md](what-runs-on-your-servers.md) |
| Use a dedicated builder server for code you do not trust | Recommended | A build can use the builder's Docker. | [builds.md](builds.md) |
| Keep the proxy updated | Recommended | Run `scripts/proxy-update.sh` with the new image tag. | [install.md](install.md#the-proxy-image) |

## Backups and the audit archive

| Item | Level | How | More |
|------|-------|-----|------|
| Object Lock or versioning on the bucket | Required for an immutable archive | Without it, whoever holds the store keys can delete files. Enter the retention days in the storage settings when Object Lock is on. Add a lifecycle rule for incomplete multipart uploads. | [backups.md](backups.md#audit-export-and-retention) |
| Run a restore drill | Recommended | A backup that was never restored is not proven. | [backups.md](backups.md) |
| Keep the audit export on | Required | It is the second copy that covers a dropped trigger. | [backups.md](backups.md#audit-export-and-retention) |

## Accounts

| Item | Level | How | More |
|------|-------|-----|------|
| Two-factor sign-in for every user | Required | The panel asks for it at enrolment. Keep recovery codes apart from the password. | [install.md](install.md#recover-a-locked-out-account) |
| Give people the lowest role they need | Required | Viewer for people who only look. Terminal and restore are Owner only. Limit the apps of a user where it fits. | [roles.md](roles.md), [app-permissions.md](app-permissions.md) |
| Disable users who leave | Required | Disabling ends their sessions and revokes their API tokens. | [install.md](install.md#disable-a-user), [sessions.md](sessions.md) |
| Short session lifetimes | Recommended | `QALAA_SESSION_IDLE_MINUTES` and `QALAA_SESSION_MAX_HOURS`. | [configuration.md](configuration.md), [sessions.md](sessions.md) |
| API tokens with a lifetime and a CI secret store | Recommended | Tokens start with `qlk_`. Create them with an expiry, keep them in masked CI variables, and revoke them when a job is retired. | [api.md](api.md#tokens) |
| Deploy rules for important apps | Recommended | Approval and freeze rules. | [deploy-rules.md](deploy-rules.md) |
| Alerts to a mailbox somebody reads | Recommended | Set `QALAA_SMTP_URL` and `QALAA_ALERT_TO`. | [monitoring.md](monitoring.md) |

## What this page does not cover

The operating system of the panel host, the reverse proxy configuration beyond the lines in [install.md](install.md), and your registry and Git hosts. Qalaa does not manage them.
