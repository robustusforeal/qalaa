# Network and ports

Every connection Qalaa opens or accepts, in one place. Use it to write firewall rules. "Required" means the panel does not work without it. Ports with a default can change: the variable that sets them is named in the row.

No connection from a managed server to the panel is needed. Qalaa has no agent: the panel always connects out to your servers.

## Connections to the panel host

| From | To | Port and protocol | Why | Required |
|------|----|-------------------|-----|----------|
| Your browser or your TLS reverse proxy | Panel | TCP 3000, HTTP. Default `127.0.0.1:3000`, set with `QALAA_BIND` | The panel and its API. It listens on loopback by default: put a TLS reverse proxy in front of it before you expose it. See [install.md](install.md). | yes |
| Users, CI jobs and the `qalaa` CLI | Your reverse proxy | TCP 443, HTTPS | Reach the panel from outside. The port is your own choice, because the reverse proxy is yours. | yes, for remote use |
| Git hosts | Your reverse proxy, path `/hooks/git/<app>` | TCP 443, HTTPS | Push webhooks for builds. See [builds.md](builds.md). | no |
| Load balancers or container health checks | Panel, path `/healthz` | The panel port | Health check. | no |

## Connections from the panel host

| From | To | Port and protocol | Why | Required |
|------|----|-------------------|-----|----------|
| Panel | Postgres | TCP 5432 by default, set in `QALAA_DATABASE_URL` | The panel's own database. | yes |
| Panel | Each managed server | TCP 22 by default, set per server, SSH | Docker commands, the monitoring snapshot, backups, the terminal. The host key is pinned. See [what-runs-on-your-servers.md](what-runs-on-your-servers.md). | yes |
| Panel | S3-compatible object store | TCP 443, HTTPS, at the endpoint you enter | Encrypted backups and the audit export. See [backups.md](backups.md). | no, needed for backups |
| Panel | SMTP server | The port in `QALAA_SMTP_URL`, for example 465 | Alert mail and invitation mail. | no |
| Panel | Alert webhook, ntfy topic, outgoing webhook receivers | TCP 443, HTTPS | Alerts and event deliveries. Only public HTTPS addresses are accepted. See [webhooks.md](webhooks.md) and [monitoring.md](monitoring.md). | no |
| Panel | Company sign-in provider | TCP 443, HTTPS | Sign-in with OpenID Connect. See [oidc.md](oidc.md). | no |
| Panel | `api.cloudflare.com` | TCP 443, HTTPS | DNS records of domains, only when a token is saved. See [dns.md](dns.md). | no |

## Connections on a managed server

| From | To | Port and protocol | Why | Required |
|------|----|-------------------|-----|----------|
| The panel host | Server | TCP 22, SSH | Management. This is the only inbound port the panel needs on a server. | yes |
| Anyone | Proxy on the server | TCP 80, HTTP. Set with `QALAA_PROXY_HTTP` | Redirect to HTTPS and ACME challenges. Keep it open if you use automatic certificates. | yes, for domains |
| Anyone | Proxy on the server | TCP 443, HTTPS. Set with `QALAA_PROXY_HTTPS` | Your apps behind their domains. | yes, for domains |
| Proxy | App containers | The app's internal port, on the shared Docker network `qalaa` | Forwarding requests. The port is the one you set for the app. Containers publish no port to the host. | yes, for domains |
| Proxy | Certificate authority (Let's Encrypt by default, or `QALAA_ACME_DIRECTORY`) | TCP 443, HTTPS | Issue and renew certificates. The authority then connects back to your server on port 80. See [domains.md](domains.md). | no |
| Server | Image registries | TCP 443, HTTPS | `docker pull` of the images you deploy. | yes, for deploys |
| Builder server | Image registry | TCP 443, HTTPS | `docker push` of images that the panel builds. See [builds.md](builds.md). | no |
| Builder server | Git host | TCP 443 for an `https://` repository address, the SSH port (22 unless the address says otherwise) for an `ssh://` or `user@host:path` address | Fetch the source of a build. | no |
| Managed database containers | Other containers | 5432, 3306 or 6379 on the `qalaa` network | Postgres, MySQL and Redis. They publish no port to the host. See [databases.md](databases.md). | no |

## A minimal firewall

On the panel host: allow your reverse proxy's public port (443), and allow outgoing connections to Postgres, to your servers on their SSH port, and to the services you use from the table above. Leave `QALAA_BIND` on loopback when the reverse proxy runs on the same host.

On a managed server: allow inbound 22 from the panel host only, and inbound 80 and 443 from anywhere when the server hosts domains. Everything else can stay closed. See [hardening.md](hardening.md).
