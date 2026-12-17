# Troubleshooting

Each entry has what you see, the cause, and what to do. The quoted messages are the English texts from `crates/qalaa-core/locales/en.json`. With the Arabic interface the same message appears in Arabic.

For domains and certificates see also [domains.md](domains.md). For locked accounts see [install.md](install.md#recover-a-locked-out-account).

## The panel does not start

**What you see.** `systemctl start qalaa` fails, or `journalctl -u qalaa` ends with a line that starts with `fatal:`.

**Cause.** A required setting is missing. The two required ones are `QALAA_DATABASE_URL` and `QALAA_SECRET_KEY`. A missing one gives a message such as `secret QALAA_SECRET_KEY is not configured (set QALAA_SECRET_KEY or QALAA_SECRET_KEY_FILE)`. A database that cannot be reached also stops the start. A variable with a value outside its range stops the start with a message that names the variable.

**What to do.** Read `journalctl -u qalaa -n 50`. Fix `/etc/qalaa/qalaa.env` (see [configuration.md](configuration.md)), then `sudo systemctl restart qalaa`. With Docker, read `docker logs qalaa`.

## The setup token is lost

**What you see.** You need `/setup` but did not copy the token.

**Cause.** The token is printed once in the log, in a line that starts with `first run: open http://`.

**What to do.** While no user exists, every start of the panel creates a new token and prints it. Restart the panel and read the log again. Once the Owner exists, `/setup` answers `404`.

## Host key does not match the pinned one

**What you see.** In the server list the status says "Host key does not match the pinned one". When you add a server the page says "The host key changed before confirmation, the server was not saved".

**Cause.** The panel pins the SSH host key when you add a server and refuses any other key. The server was reinstalled, its SSH keys were regenerated, the address now points to another machine, or someone is between the panel and the server.

**What to do.** Find out which of these happened. If you know the key changed, open the server's **Edit** page, enter the address again and compare the new fingerprint: the page says "This key differs from the one pinned now. Confirm only if you expect the change." Confirm only then. The server keeps its apps and history. Do not confirm a key you cannot explain.

## Unpinned server

**What you see.** The same status as above, "Host key does not match the pinned one". The panel log says `no host key is pinned for this server`.

**Cause.** The server has no pinned fingerprint. The panel refuses to connect to a server without one, so it can never reach a server by accident.

**What to do.** Add the server again through **Add a server** and confirm the fingerprint, or use **Edit** on the server and confirm the key.

## The panel cannot connect, or SSH is refused

**What you see.** Status "Unreachable". When you add a server: "Could not connect to the server".

**Cause.** Several things give the same answer: the host or port is wrong, a firewall blocks the port, the panel's key is not in `~/.ssh/authorized_keys` of that user, or the user cannot run Docker (next entry).

**What to do.**

1. Open **Add a server**, then **Show the panel SSH key to authorize on the server**. Run the command shown on the server, as the SSH user you entered.
2. Check the host, port and user. Check that the panel host can reach the SSH port.
3. Read the panel log. A failed status check logs `status check failed for <server>` with the reason.

## Docker is not usable by the SSH user

**What you see.** The server is "Unreachable" even though SSH works from your own shell, or the Security page shows "Docker version" as unknown: "Could not be read. The SSH user cannot talk to the Docker daemon."

**Cause.** The panel checks a server by running `docker version` over SSH. If that command fails for the SSH user, the server is shown as unreachable. A user who is not allowed to use the Docker socket gets "permission denied".

**What to do.** Log in as the SSH user and run `docker version`. If it says permission denied, give that user access to Docker, for example by adding it to the `docker` group, then log in again. Docker access is close to root on that server, so use a dedicated user (see [hardening.md](hardening.md)).

## The SSH key needs a passphrase

**What you see.** The status says "The key needs a passphrase: set QALAA_SSH_KEY_PASSPHRASE_FILE" or "The key passphrase is wrong".

**What to do.** Put the passphrase in a file with mode 600 and set `QALAA_SSH_KEY_PASSPHRASE_FILE` to its path. One passphrase serves every key the panel uses. See [configuration.md](configuration.md).

## The image could not be pulled

**What you see.** A failed deploy with "The image could not be pulled".

**Cause.** The server cannot reach the registry, the digest does not exist, or the registry needs a login that is not set.

**What to do.** Check the image name and digest. For a private registry add its login in the panel (see [builds.md](builds.md)). Try `docker pull REPO@sha256:...` on the server as the SSH user.

## The health check never passes

**What you see.** A failed deploy with "The new container did not pass the health check in time. The old one is still running." or "The new container stopped before it passed the health check. The old one is still running."

**Cause.** The new container does not answer the health check as configured: the app listens on another port than the one set for the app, the health path is wrong, the app returns a status the check does not accept, the app needs more time than the wait, or it crashes at start.

**What to do.** The old version keeps serving, so there is no outage. On the app page open the deploy log. Check the app's port and the "Health check path". Under **Health check** you can pick the accepted status codes ("2xx only", or "2xx and 3xx (redirects count as healthy)") and the seconds to wait (5 to 600). Read the container logs. Fix the app or the settings and deploy again.

## The domain shows 502

**What you see.** The browser shows `502`.

**Cause.** The proxy runs but cannot reach the container: the app is stopped, listens on another port, or `qalaa-proxy` and the app are not on the same `qalaa` Docker network. If the proxy itself is down the browser cannot connect at all.

**What to do.** Check the app on the app page. On the server run `docker ps` and look for `qalaa-proxy-net` and `qalaa-proxy`. After a host reboot, if the site is down, run `sh scripts/proxy-update.sh --restart`. Never restart `qalaa-proxy-net` alone. See [install.md](install.md#the-proxy-image).

## No certificate is issued

**What you see.** The Certificate column says "Waiting for a certificate" or "Certificate request failed".

**Cause and what to do.**

- **DNS is not ready.** The domain must point at the server. Press **Check DNS** and read "The domain does not point to this server yet. Update its DNS record and check again."
- **Port 80 is closed.** The certificate authority must reach port 80 on the server. Open it in the firewall and at your hosting provider.
- **The ACME terms were not accepted.** The failure reason reads `set QALAA_ACME_TOS_AGREED=1 to accept the CA terms`. Put `QALAA_ACME_TOS_AGREED=1` in `~/.qalaa/proxy.env` and run `sh scripts/proxy-update.sh --restart`.
- **Too many failed tries.** After a failed request the proxy waits one hour. Use the staging directory (`QALAA_ACME_DIRECTORY`) while you test.

More in [domains.md](domains.md).

## The proxy config differs from the panel

**What you see.** "The file on the server differs from the applied version" or "There is no config file on the server". After a failed write: "The proxy config could not be applied. The previous config is still in place."

**What to do.** Press **Apply the config again** on the app page. If it fails again, check that the proxy directory `~/.qalaa/proxy` is owned by the SSH user and has free space.

## Log follow or the terminal stops without an error

**What you see.** **Follow** shows nothing new, or the terminal does not open, behind your own reverse proxy.

**Cause.** The reverse proxy in front of the panel does not pass the WebSocket headers.

**What to do.** Use the nginx block in [install.md](install.md#nginx) (the `Upgrade` and `Connection` headers and a long `proxy_read_timeout`).

## Too many login attempts

**What you see.** "Too many attempts, wait a while and try again".

**Cause.** Failed logins are limited per account and per address (5 and 20 in 15 minutes). The counters are in memory.

**What to do.** Wait 15 minutes. A restart of the panel resets the counters.

## Locked out because of two-factor sign-in

**What you see.** "This account has not finished setting up two-factor sign-in. Ask an Owner or Admin for a new invitation."

**What to do.** Use a recovery code at sign-in. If you have none, an Owner resets your second factor on the Users page. If the only Owner is locked out, run the reset command on the panel host. The steps are in [install.md](install.md#recover-a-locked-out-account).

## The secret key is lost

**What you see.** After a restore or a move the panel starts with a new `QALAA_SECRET_KEY`. Deploys fail with "The stored environment variables could not be decrypted". Users cannot complete two-factor sign-in. Backups cannot be opened.

**Cause.** `QALAA_SECRET_KEY` seals every stored secret: app environment variables, registry and S3 credentials, webhook secrets, second factors and backups. A new key does not open data sealed with the old one. The key cannot be recovered or regenerated.

**What to do.** Look for a copy of the old key (password manager, the old `/etc/qalaa/qalaa.env`) and put it back. If there is no copy, the sealed data is gone. You must enter again the app secrets, storage keys and webhook secrets, and each user must enrol their second factor again (an Owner can reset it, see above). Prevention: keep a copy apart from the panel. See [install.md](install.md#back-up-the-key) and [backups.md](backups.md#the-panels-own-database).
