# Domains, HTTPS and the proxy

This page follows one domain from the form in the panel to a working certificate. The proxy is `qalaa-proxy`. It runs on each app server, listens on ports 80 and 443, and sends each request to the right container by host name.

Adding and changing a domain needs the Owner or Admin role (`ManageApps`, see [roles.md](roles.md)). A Viewer sees a summary only.

## Before you start

1. **The proxy is running on the app server.** The panel does not start it for you. Follow [install.md](install.md#the-proxy-image) (`scripts/proxy-update.sh`).
2. **Ports 80 and 443 are open** on the app server, from the internet. The proxy needs port 80 to prove to the certificate authority that you own the name (HTTP-01 challenge), and port 443 for visitors. See [ports.md](ports.md).
3. **The ACME settings are set** in `~/.qalaa/proxy.env` on the app server: `QALAA_ACME_TOS_AGREED=1` is required, `QALAA_ACME_EMAIL` is optional. Without the agreement no certificate is requested. Every variable is in [configuration.md](configuration.md#proxy-qalaa-proxy). While you test, point `QALAA_ACME_DIRECTORY` at the Let's Encrypt staging directory, so a mistake does not use up the production limits.
4. **The DNS record exists.** Create an `A` record (and `AAAA` if the server has IPv6) for the domain that points at the address of the app server, the same host you entered under **Add a server**. The panel can create it for you: see [dns.md](dns.md).

## Add a domain

1. Open the app page (**Apps**, then the app). Find the section **Domains**.
2. Type the name in the field "Domain name, for example app.example.com" and press **Add a domain**.
3. The panel checks the name. It must be a DNS name in lower case with at least two labels. An IP address is refused ("The domain name is not valid..."). A name that another app already uses is refused ("This domain is already in use").
4. The panel then looks up the domain and the server host. If they share at least one address, the domain becomes **Verified**. If not, it stays **Not verified**. The check only does DNS lookups. It opens no connection to either side.
The panel checks a domain that is not verified again by itself: after 1 minute, then with a doubling gap up to 1 hour, for 2 days after it was added. **Check DNS** works at any time.
5. When the domain is verified, the panel writes the proxy config to the server. A domain that is not verified is not routed.

If DNS was not ready, fix the record and press **Check DNS** next to the domain. A mismatch shows "The domain does not point to this server yet. Update its DNS record and check again."

The route goes to the app's current container on the shared Docker network `qalaa`, by container name and the app's port.

## The certificate

The proxy asks Let's Encrypt for a certificate for every host in its route file that has none. The **Certificate** column shows one of four states:

| Column text | Meaning |
|-------------|---------|
| Not served yet | The proxy has no entry for this host yet. |
| Waiting for a certificate | A request is in progress. |
| Certificate issued | The certificate is stored and in use. |
| Certificate request failed | The last try failed. The reason is shown to the Owner and Admin next to the state. |

Behavior you can rely on, from `crates/qalaa-proxy/src/acme.rs` and `certs.rs`:

- The proxy checks its hosts every 30 seconds.
- After a failed request a host waits one hour before the next try, so repeated failures stay inside the CA's limits.
- A certificate with 30 days or less left is renewed.
- When you remove a domain, its certificate is removed from the proxy volume once the new config is active.
- The ACME account key and the certificates live in the proxy directory (`QALAA_PROXY_DIR`, which `proxy-update.sh` mounts from `~/.qalaa/proxy`).

Check the result from outside the server: open `https://YOUR_DOMAIN`. Port 80 answers a known host with a redirect to HTTPS, keeping the path and query. An unknown host gets `404`.

## The route file, its version and drift

The panel keeps the list of domains in its database and turns it into one file on each server: `~/.qalaa/proxy/routes.json`. The proxy reads it and reloads it without dropping connections.

- **Version.** Each change to the routes makes a new version number. The proxy page block shows "Applied config version" (what the panel wrote) and "Version reported by the proxy" (what the proxy runs).
- **Safe write.** The panel writes the file, reads it back and compares its SHA-256 with what it meant to write. Only then is the version marked applied. If the write fails, the panel puts the last good file back and shows "The proxy config could not be applied. The previous config is still in place."
- **Invalid file.** The proxy validates the file. A file it cannot accept is refused and the proxy keeps serving its previous routes.
- **Drift.** Drift means the file on the server is not the file the panel applied, for example because someone edited it by hand. The **State on the server** line says one of: in sync, the file differs from the applied version, there is no config file, the server could not be reached, or no config has been applied yet. Drift is shown in the panel. There is no alert for it yet (see the threat model).
- **Repair.** Press **Apply the config again** to write the applied version back.

## Maintenance page

On the app page, **Maintenance mode** switches on a page that answers every visitor with status `503` and a `Retry-After` header of 120 seconds. You can add a plain text message (up to 500 characters) and a list of addresses that still reach the app. Switching it only rewrites the route file, so open connections are not dropped.

## Basic auth, IP allow list and other rules

Open the domain's **Access control** row to set:

- **Allowed addresses**: one address or range per line (IPv4 or IPv6, at most 100 entries). Empty means everyone. Any bad line refuses the whole list.
- **Basic auth**: a user name (1 to 64 letters, digits or `. _ @ -`) and a password of 12 to 256 characters. Only an Argon2 hash is stored. A new or changed user name needs a new password with it.

The proxy applies the checks in this order, and a denied client never costs a password hash:

1. Blocked addresses, or an address outside the allow list: `403`.
2. Maintenance mode, for clients outside its allow list: `503`.
3. Basic auth: `401` with a `WWW-Authenticate` challenge. Too many wrong passwords from one address give `429`. Only a few new passwords are checked at once; the rest wait their turn.

Rate limits and blocked addresses are in [rate-limits.md](rate-limits.md). A permanent redirect to another domain of the same app, and the HSTS header, are in the **Redirect and HSTS** row. HSTS is offered as 5 minutes, 1 day, 30 days or 1 year, because browsers keep the rule for the whole time and it is hard to undo. Start short.

## When it does not work

| What you see | Likely cause | What to do |
|--------------|--------------|------------|
| "Not verified" and "The domain does not point to this server yet" | The DNS record is missing, wrong, or not yet visible to the panel host. | Fix the record, wait for DNS to update, press **Check DNS**. |
| Domain is verified, certificate stays "Waiting for a certificate" or "Certificate request failed" | Port 80 is closed or blocked from the internet, so the challenge cannot be answered. | Open port 80 on the app server and in any cloud firewall. The next try runs within an hour. |
| "Certificate request failed" with a message about `QALAA_ACME_TOS_AGREED` | The CA terms were not accepted. | Set `QALAA_ACME_TOS_AGREED=1` in `~/.qalaa/proxy.env` and run `sh scripts/proxy-update.sh --restart`. |
| Failed after several tries | Let's Encrypt limits failed validations. | Fix the cause, wait, and use the staging directory while you test. |
| "State on the server" says there is no config file or the file differs | The file was removed or edited, or the proxy directory is not the one the panel writes to. | Press **Apply the config again**. Check that the proxy runs as the user that owns `~/.qalaa/proxy`. |
| "The server could not be reached" | The panel cannot open SSH to the server. | See [troubleshooting.md](troubleshooting.md). |
| The domain answers `404` | The host is not in the applied config, or the domain is not verified. | Verify the domain, then apply the config. |
| The domain answers `502` | The proxy cannot reach the container. | Check that the app runs and listens on its port. |

More symptoms are in [troubleshooting.md](troubleshooting.md).
