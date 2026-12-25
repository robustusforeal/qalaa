# Documentation

Every page in this folder is listed once below. The pages are in English, except where a page says Arabic.

## Start here

| Page | What it covers |
|------|----------------|
| [install.md](install.md) | Requirements, the installer, Docker, the proxy image, HTTPS, upgrade, account recovery, uninstall. |
| [tutorial.ar.md](tutorial.ar.md) | Arabic. A walk from install to a first app and a domain. Not tested yet. |
| [configuration.md](configuration.md) | Every environment variable. |
| [troubleshooting.md](troubleshooting.md) | The messages you can meet and what to do. |
| [hardening.md](hardening.md) | A checklist to harden the panel, the database and the servers. |

## Using the panel

| Page | What it covers |
|------|----------------|
| [roles.md](roles.md) | What Owner, Admin and Viewer can do. |
| [app-permissions.md](app-permissions.md) | Limit a user to chosen apps. |
| [sessions.md](sessions.md) | Sessions and how to end them. |
| [oidc.md](oidc.md) | Sign in with an OpenID Connect provider. |
| [domains.md](domains.md) | Domains, DNS, certificates, maintenance mode and access control. |
| [dns.md](dns.md) | Create DNS records at Cloudflare when a domain is added. |
| [databases.md](databases.md) | Managed Postgres, MySQL and Redis. |
| [stacks.md](stacks.md) | Deploy several services from one compose file, with secrets and domains. |
| [volumes.md](volumes.md) | Named volumes for apps, and deleting an app with or without its data. |
| [adopt.md](adopt.md) | Bring a running container under management. |
| [builds.md](builds.md) | Built-in builds, registries and gated promotion. |
| [previews.md](previews.md) | A preview deployment for each pull request. |
| [deploy-rules.md](deploy-rules.md) | Approval and freeze rules for deploys. |
| [auto-rollback.md](auto-rollback.md) | Roll back automatically after a bad deploy. |
| [rollout.md](rollout.md) | Give a new version a share of the requests first. |
| [image-scanning.md](image-scanning.md) | Scan an image for known vulnerabilities before a deploy, and refuse it by rule. |
| [templates.md](templates.md) | One-click templates. |
| [import.md](import.md) | Import apps from another panel. |
| [workspace.md](workspace.md) | Describe apps, domains and health checks in one file, review the plan, apply it. |
| [moving-apps.md](moving-apps.md) | Move an app to another server. |
| [projects.md](projects.md) | Projects with staging and production environments, and promotion. |
| [self-update.md](self-update.md) | Update the panel from its own page. |
| [recovery.md](recovery.md) | Recover a lost server. |
| [backups.md](backups.md) | Scheduled backups, restore drills, the audit export and the panel's own database. |
| [monitoring.md](monitoring.md) | Monitoring, alerts and the container terminal. |
| [log-search.md](log-search.md) | Search logs across apps. |
| [webhooks.md](webhooks.md) | Outgoing webhooks. |
| [rate-limits.md](rate-limits.md) | Rate limits and blocked addresses. |
| [audit-actions.md](audit-actions.md) | Every audit action name. |

## Automation

| Page | What it covers |
|------|----------------|
| [api.md](api.md) | The token API, with shell, GitLab CI and GitHub Actions examples. |
| [cli.md](cli.md) | The `qalaa` command line client. |

## How it works and what it does to your servers

| Page | What it covers |
|------|----------------|
| [architecture.md](architecture.md) | The five crates, the deploy flow, where state lives, the workers. |
| [what-runs-on-your-servers.md](what-runs-on-your-servers.md) | The commands and files Qalaa uses on a managed server. |
| [ports.md](ports.md) | Every connection, for firewall rules. |
| [threat-model.md](threat-model.md) | Assets, threats, mitigations and known limits. |
| [DESIGN.md](DESIGN.md) | Arabic. The design document. |

## Demo

| Page | What it covers |
|------|----------------|
| [demo.md](demo.md) | Read-only demo mode. |
| [demo-deploy.md](demo-deploy.md) | Host the public demo. |

## For contributors

| Page | What it covers |
|------|----------------|
| [development.md](development.md) | Local Postgres, the test suite, fuzzing and the migration rules. |
| [translating.md](translating.md) | Fix a text or add a language. |
| [release.md](release.md) | How a release is made and verified. |
| [brand.md](brand.md) | Brand placeholder. |
| [decisions/0001-i18n-and-migrations.md](decisions/0001-i18n-and-migrations.md) | Why the translations and migrations work as they do. |

See also [CONTRIBUTING.md](../CONTRIBUTING.md) at the root of the repository.
