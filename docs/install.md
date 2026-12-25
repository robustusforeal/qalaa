# Install

> **Status: pre-alpha.** The release pipeline exists but has not been run on a real tag yet, so no signed release is published. Until the first release, the one-line installer stops with a message saying it found no release, and the only way to run Qalaa is to build from source (see the README). Everything below describes what the first release will do.

## Requirements

For the panel host:

- Linux, x86_64 or aarch64, with systemd. glibc 2.35 or newer (Ubuntu 22.04, Debian 12 or newer).
- Postgres 14 or newer that the panel host can reach. The panel creates its tables itself at start.
- `curl`, `tar`, `sha256sum` and `base64` (present on every common distribution).
- `libssl3` if you run `qalaa-proxy` from the tarball. The panel itself does not need it. The container image has it.
- A TLS reverse proxy in front of the panel, or an SSH tunnel. The panel listens on `127.0.0.1:3000` by default and sets `Secure` cookies.
- Optional: [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) so the installer can verify the signature, not only the checksum.

The servers you deploy to need Docker and an SSH account that can run it. Qalaa installs no agent on them. See [DESIGN.md](DESIGN.md).

## One-line install

```
curl -fsSL https://raw.githubusercontent.com/robustusforeal/qalaa/main/install.sh | sudo sh
```

To read the script first, or to pin a version of the installer itself:

```
curl -fsSLO https://raw.githubusercontent.com/robustusforeal/qalaa/v0.1.0/install.sh
less install.sh
sudo QALAA_VERSION=v0.1.0 sh install.sh
```

The installer:

1. Finds the latest release (or `QALAA_VERSION`) and downloads the tarball for your CPU, `SHA256SUMS` and the signature bundle.
2. Verifies the checksum. If `cosign` is installed it also verifies the signature of `SHA256SUMS` against this repository's release workflow, and refuses to continue on a mismatch. Without `cosign` it says so clearly and checks the checksum only. Set `QALAA_REQUIRE_COSIGN=1` to make a missing `cosign` an error.
3. Installs `qalaa-web` and `qalaa-proxy` into `/usr/local/bin` (`QALAA_INSTALL_DIR` changes it).
4. Creates the `qalaa` system user, `/var/lib/qalaa` and `/etc/qalaa`.
5. Creates `/etc/qalaa/qalaa.env` with mode 600 and a fresh `QALAA_SECRET_KEY` taken from `/dev/urandom`. The key is written straight to the file and never printed. If a key is already configured (`QALAA_SECRET_KEY` or `QALAA_SECRET_KEY_FILE` in that file, or set by the systemd unit or a drop-in), it is **never overwritten** and no second key is added. An upgrade that finds no key warns instead of generating one.
6. Installs and enables the `qalaa.service` unit. It does not start it, because the database URL is not set yet.

Running it again is safe: it upgrades the binaries, rewrites the unit file, restarts the service if it was running, and leaves the env file, the key and your data alone.

Then finish the setup:

1. Create a Postgres database and a user for it.
2. Edit `/etc/qalaa/qalaa.env` and set `QALAA_DATABASE_URL` (or point `QALAA_DATABASE_URL_FILE` at a file). Every variable is described in [configuration.md](configuration.md).
3. **Back up the key** (see below).
4. `sudo systemctl start qalaa`, then `journalctl -u qalaa -f`.
5. On the first start the log prints a one-time setup token. Open `/setup` on the panel and enter it to create the Owner account. Reach the panel through your TLS reverse proxy, or with an SSH tunnel: `ssh -L 3000:127.0.0.1:3000 you@server`, then open `http://127.0.0.1:3000/setup`.

## Add a server

Which ports must be open between the panel, your servers and the internet is in [ports.md](ports.md). If something does not work, see [troubleshooting.md](troubleshooting.md). To harden the setup, see [hardening.md](hardening.md).

The panel has its own SSH key. You do not create it by hand.

1. Sign in as an Owner or Admin and open **Add a server**, then the link **Show the panel SSH key**. The first visit creates an ed25519 key pair at `/var/lib/qalaa/ssh/target_ed25519` (`QALAA_SSH_KEY_PATH` changes the path). The private file has mode 600 and is never shown. Creation is written to the audit log.
2. Copy the command on that page and run it on the target server, as the SSH user you will use. It appends the panel's public key to `~/.ssh/authorized_keys`.
3. Back on **Add a server**, enter the host, port and user. The key path is already filled in. The panel shows the host key fingerprint for you to confirm, then pins it. On confirming (and on editing a server) it also logs in and runs `docker version`; if the key is rejected or Docker is missing or not permitted, it says so and saves only if you tick "Save anyway". The server list shows the pinned fingerprint of each server.

### Rotating the key

The Owner can replace the key from the key page, without downtime:

1. Open the key page and use **Create a new key**. The confirmation names how many servers use the current key. The new key is written next to the old one (`<key path>.next`); the old key keeps working.
2. Run the command shown for the new key on every server.
3. Press **Test the connection to each server**. Each server answers: accepted, key refused, host key refused or unreachable.
4. Press **Switch to the new key**. The panel tests every server again and switches only if all accept the new key, then keeps the old key as `<key path>.previous`. If any server refuses, the old key stays active. The Owner can tick the override box to switch anyway; those servers are unreachable until the key is authorized on them.

**Discard the new key** removes a waiting key. Every step needs the Owner and a recent re-authentication, and creating, testing, switching and discarding are written to the audit log (counts only, never the key).

A key stored with a passphrase works too: see `QALAA_SSH_KEY_PASSPHRASE_FILE` in [configuration.md](configuration.md). A new key created while it is set is stored with the same passphrase.

If you put a reverse proxy in front, add `QALAA_TRUST_PROXY=true` to the env file only when that proxy always sets `X-Forwarded-For`.

## Manual install

Use this when you do not want a script on your server. Replace the version and the CPU (`x86_64` or `aarch64`).

```
V=0.1.0
A=x86_64
B=https://github.com/robustusforeal/qalaa/releases/download/v$V
curl -fsSLO $B/qalaa-$V-linux-$A.tar.gz
curl -fsSLO $B/SHA256SUMS
curl -fsSLO $B/SHA256SUMS.sigstore.json
```

Verify as described in [release.md](release.md), then:

```
tar -xzf qalaa-$V-linux-$A.tar.gz
sudo install -m 0755 qalaa-$V-linux-$A/qalaa-web /usr/local/bin/qalaa-web
sudo useradd --system --home-dir /var/lib/qalaa --no-create-home --shell /usr/sbin/nologin qalaa
sudo install -d -m 0750 -o qalaa -g qalaa /var/lib/qalaa
sudo install -d -m 0750 -o root -g qalaa /etc/qalaa
sudo sh -c 'umask 077; printf "QALAA_SECRET_KEY=%s\n" "$(head -c 32 /dev/urandom | base64)" > /etc/qalaa/qalaa.env'
```

Add `QALAA_DATABASE_URL` to `/etc/qalaa/qalaa.env`, then create a systemd unit. Use the one `install.sh` writes as a model (read the heredoc in the script): it runs `qalaa-web` as the `qalaa` user with `EnvironmentFile=/etc/qalaa/qalaa.env` and a read-only file system except `/var/lib/qalaa`.

## Docker

The image `ghcr.io/robustusforeal/qalaa` holds both binaries, runs as a non-root user (uid 65532) and has no shell. It carries no secret: give it the database URL and the key at run time, from files.

```
sudo install -d -m 0750 -o 65532 /etc/qalaa/secrets
printf '%s' 'postgres://qalaa:PASSWORD@DB_HOST:5432/qalaa' | sudo tee /etc/qalaa/secrets/database_url >/dev/null
head -c 32 /dev/urandom | base64 | sudo tee /etc/qalaa/secrets/secret_key >/dev/null
sudo chown 65532 /etc/qalaa/secrets/*
sudo chmod 400 /etc/qalaa/secrets/*
sudo install -d -o 65532 -m 700 /var/lib/qalaa/ssh

docker run -d --name qalaa --restart unless-stopped \
  -p 127.0.0.1:3000:3000 \
  -v /etc/qalaa/secrets:/run/secrets:ro \
  -v /var/lib/qalaa/ssh:/var/lib/qalaa/ssh \
  -e QALAA_DATABASE_URL_FILE=/run/secrets/database_url \
  -e QALAA_SECRET_KEY_FILE=/run/secrets/secret_key \
  ghcr.io/robustusforeal/qalaa:0.1.0
```

`DB_HOST` must be reachable from inside the container. Inside the image the panel listens on `0.0.0.0:3000`, so publish the port on loopback only, as above, and put the TLS reverse proxy in front. Use a version tag, not `latest`. Pull the setup token from `docker logs qalaa`.

### The proxy image

The proxy has its own image, `ghcr.io/robustusforeal/qalaa-proxy:0.1.0` (the panel image also carries the binary, but use this one on app servers). Run it on each managed server, on the Docker network `qalaa`, as the user that owns `~/.qalaa/proxy` (the panel writes `routes.json` there over SSH, and the proxy stores its certificates there):

```
sh scripts/proxy-update.sh ghcr.io/robustusforeal/qalaa-proxy:0.1.0
```

The script creates the network `qalaa` and `~/.qalaa/proxy` if they are missing and runs the proxy as your user. Put the ACME settings in `~/.qalaa/proxy.env` (optional, mode 600, one `NAME=value` per line, for example `QALAA_ACME_EMAIL=you@example.com`, `QALAA_ACME_TOS_AGREED=1` and `RUST_LOG=info`); the script passes the file to the container with `--env-file`. A small holder container, `qalaa-proxy-net`, owns the ports 80 and 443 and the network; the proxy container `qalaa-proxy` joins it. An image that exists only locally is used as is; the script pulls only a missing image.

To update, run the same command with the new image tag. The new proxy takes over the listening sockets from the old one, so no connection is refused during an update. The very first run, or a move from an older single-container setup, is the only one that cuts for a few seconds.

Never restart `qalaa-proxy-net` alone: `qalaa-proxy` would stay "Up" but attached to the dead namespace and the site would be down. Use `sh scripts/proxy-update.sh --restart`, which restarts the holder and then the proxy in order. After a host reboot check the site, and if it is down run `--restart`.

The proxy binds ports 80 and 443 without root because the holder sets `net.ipv4.ip_unprivileged_port_start=0`. `QALAA_ACME_TOS_AGREED=1` means you accept the certificate authority's terms. The variables are in [configuration.md](configuration.md). Verify the image signature first: [release.md](release.md). The panel does not start this container for you.

### Use the Caddy you already run

A server that already runs Caddy on ports 80 and 443 cannot also run `qalaa-proxy`. Open an app of that server, go to the Proxy block and choose "A Caddy I already run". The panel then writes `~/.qalaa/proxy/Caddyfile` next to `routes.json`, built from the same route list, and the page shows the one line to add to your own Caddyfile. Certificates are Caddy's job: the panel starts no proxy on that server and keeps no certificate settings for it.

The complete Caddyfile of a server, with the line the panel gives you and nothing else (replace `deploy` with the SSH user of the server in the panel):

```
{
	email you@example.com
}

import /home/deploy/.qalaa/proxy/Caddyfile
```

The panel shows the `import` line with the home folder `/home/<ssh user>` (`/root` for root). If the SSH user's home is elsewhere, use that folder instead; the panel writes under `~/.qalaa/proxy` of whatever the home is.

The generated file has one site block per verified domain:

```
# Generated by Qalaa from routes.json version 7. Do not edit.

app.example.com {
	reverse_proxy qalaa-web-1a2b:8080
}
```

Caddy resolves the upstream by container name, so it has to join the Docker network `qalaa`, where the apps run. If Caddy runs in Docker:

```
docker network connect qalaa caddy
```

or add `networks: [qalaa]` to its Compose service, with `qalaa` declared `external: true`. Mount `~/.qalaa/proxy` into the container at the same path, so the `import` line resolves. After each apply Caddy has to read the new file: run `caddy reload`, or reload it from a deploy hook of your own.

Things to know about this mode:

- The panel writes the files with mode 600 (owner only). Caddy or Traefik has to run as the SSH user of the server (or as root) to read them; for another user, grant it read access to the `~/.qalaa/proxy` folder with a group or an ACL that survives rewriting, since a plain `chmod` is undone by the next change.
- Only plain routes are written. Passwords, allow and block lists, rate limits, maintenance pages, HSTS and redirects are features of `qalaa-proxy`. Applying is refused, with a message, while a domain of that server uses one, so a host is never served without its rule.
- The panel still checks drift: it compares `routes.json` with the version it applied and the `Caddyfile` with what that version renders to. A change in either shows as drift, and applying repairs it. An apply that changes nothing writes nothing.
- Switching a server back to "The managed proxy" stops writing the `Caddyfile`; the old file stays where it is.
- Stop `qalaa-proxy` before you switch a server to Caddy, because both want ports 80 and 443.

### Use the Traefik you already run

Choose "A Traefik I already run" in the same Proxy block, and give the name of your HTTPS entrypoint (`websecure` by default). The panel writes `~/.qalaa/proxy/qalaa.yml`, a dynamic configuration for the file provider, with one router and one service per domain:

```
# Generated by Qalaa from routes.json version 7. Do not edit.
http:
  routers:
    qalaa_app_example_com:
      rule: "Host(`app.example.com`)"
      entryPoints:
        - "websecure"
      service: "qalaa_app_example_com"
  services:
    qalaa_app_example_com:
      loadBalancer:
        servers:
          - url: "http://qalaa-web-1a2b:8080"
```

Add this block to the static configuration of Traefik (the page shows it with your SSH user and entrypoint filled in), and join Traefik to the Docker network `qalaa`:

```
entryPoints:
  websecure:
    address: ":443"
    http:
      tls: {}
providers:
  file:
    directory: /home/deploy/.qalaa/proxy
    watch: true
```

The file provider loads only `.yml`, `.yaml` and `.toml` files, so `routes.json` beside it is ignored. The routers carry no `tls` section, so they inherit the TLS settings of the entrypoint: keep `http.tls` on the entrypoint as shown, and put the certificate resolver, if you use one, under it (`http.tls.certResolver`). Qalaa writes no certificate settings. The rules of the Caddy section apply in the same way: plain routes only, the same drift check, and no rewrite when nothing changed.
## Put the panel behind HTTPS

The panel speaks plain HTTP on `127.0.0.1:3000`. Put a TLS reverse proxy in front of it. With Caddy, which gets the certificate by itself, `/etc/caddy/Caddyfile` is:

```
your.domain {
    reverse_proxy 127.0.0.1:3000
}
```

Then set these in `/etc/qalaa/qalaa.env` and restart the panel:

```
QALAA_TRUST_PROXY=true
QALAA_PUBLIC_URL=https://your.domain
```

That file is for script installs. With Docker, pass both as `-e` flags to `docker run` (for example `-e QALAA_TRUST_PROXY=true -e QALAA_PUBLIC_URL=https://your.domain`), then remove and recreate the container. A plain restart keeps the old environment. The panel SSH key lives in the `/var/lib/qalaa/ssh` mount from the `docker run` above. A named volume (`-v qalaa-state:/var/lib/qalaa`) works too and needs no `chown`. A container that was started with neither keeps the key in an unnamed volume that a new container does not pick up, and `docker rm -v` deletes it. Before you remove such a container, copy the key out: `sudo install -d -o 65532 -m 700 /var/lib/qalaa/ssh`, then `sudo docker cp qalaa:/var/lib/qalaa/ssh/. /var/lib/qalaa/ssh/` and `sudo chown -R 65532 /var/lib/qalaa/ssh`.

### nginx

The log follow and the container terminal use WebSockets. If nginx does not pass the `Upgrade` and `Connection` headers, both stop working without an error message. This server block is complete, apart from your domain and certificate paths. Replace `your.domain` in `server_name` and in the certificate paths with your panel domain:

```
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    server_name your.domain;

    ssl_certificate     /etc/ssl/your.domain/fullchain.pem;
    ssl_certificate_key /etc/ssl/your.domain/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 3600s;
    }
}
```

The `map` block goes in the `http` context (for example in a file under `/etc/nginx/conf.d/`), outside `server`. The terminal closes after 15 minutes without input, so `proxy_read_timeout` must be larger than that, or nginx closes an idle terminal first. The 3600s above leaves plenty of room.

Set `QALAA_TRUST_PROXY=true` only because this block sets `X-Forwarded-For`, and only when nginx is the single reverse proxy in front of the panel, with no CDN or load balancer before it (see `docs/configuration.md`). With a proxy that does not set the header, or with more than one proxy in front, leave it off. Set `QALAA_PUBLIC_URL` to the same address your users open, in the env file or as a `-e` flag as described above.

To check the setup, open a log page and press **Follow**, then make the app write a log line (for example, load one of its pages). The new line should appear. Follow only shows lines written after you press it, so a quiet app shows nothing.

`qalaa-proxy` on a managed server needs ports 80 and 443 on that machine. So the panel server and an app server are normally different machines, unless the panel's own TLS proxy is moved elsewhere.
## Upgrade

- Script install: run the installer again (`sudo QALAA_VERSION=v0.2.0 sh install.sh`, or without the variable for the latest release). The panel restarts. Migrations run at start and only move forward, so **take a database backup first** and read the release notes.
- Docker: pull the new tag, stop and remove the container, run it again with the same secret files.

After an upgrade that renames the session cookie to `__Host-qalaa_session`, every user signs in again once.

There is no automatic downgrade. To go back, restore the database backup and install the older version.

## Recover a locked-out account

A signed-in user changes their own authenticator or makes new recovery codes on **Two-factor sign-in** (`/settings/2fa`), which also shows how many codes are left. It asks for the password and a current code or recovery code. The old authenticator works until a code from the new one is accepted, and the user's other sessions end.

Two-factor sign-in is required for every role. If the only Owner loses the phone and the recovery codes, nobody inside the panel can reset them. The way back is a command on the panel host, which already holds the database:

```
# script install: root reads the private env file, then the command runs as the qalaa user
sudo sh -c 'set -a; . /etc/qalaa/qalaa.env; set +a; exec runuser -u qalaa -- qalaa-web reset-2fa --user NAME'
# Docker
docker exec qalaa qalaa-web reset-2fa --user NAME
```

It needs `QALAA_DATABASE_URL` (or the `_FILE` variant) in its environment, as above. The env file stays root-only (mode 600). For that user it:

1. Clears the second factor and deletes the recovery codes and every session, and revokes the user's API tokens. The password, role and history are kept.
2. Writes a system audit row (`user.2fa_reset`) in the same transaction, so a reset that cannot be recorded does not happen and the command reports an error. The token is never written to the log.
3. Prints a one-time recovery token. Hand it to the user over a channel you trust.

The user opens `/recover` on the panel, enters the token and their password, and sets up the authenticator app again. An account that only signs in through the company provider has no password and uses the token alone, so treat that token like a password. That page only starts the same enrol session the setup token and an invite start, so neither a password alone nor, for an account with a password, a token alone can choose a second factor. The token works once, expires after one hour, and a new run replaces an older token. Using it is also written to the audit log.

### Reset another user's second factor from the panel

An Owner can do the same for any Admin or Viewer on the Users page ("Reset two-factor"). It asks the Owner to confirm with a password or code first (valid for five minutes, as for the terminal), clears the factor, recovery codes and sessions of that user, revokes their API tokens, and shows the one-time token once. The user enters it on `/recover`. The audit row `user.2fa_reset` names the Owner and the target user. The Owner account is refused here, including your own: for an Owner use the host command above.

### Disable a user

The Users page also has "Disable" and "Enable". A disabled user keeps the account, the role and every audit row, but cannot sign in by password, invitation, recovery token or company sign-in. Disabling ends the user's sessions and revokes their API tokens (enabling does not bring the tokens back). The Owner account cannot be disabled. The audit rows are `user.disable` and `user.enable`.

### Change your own password

Any signed-in user can open "Password" in the sidebar (`/settings/password`) and enter the current password, the new one twice and a fresh two-factor code. A wrong password or code gives the same message as a failed sign-in and counts toward the same rate limit. On success every other session of that user ends, and `user.password_change` is written to the audit log (never the passwords).

### A forgotten password

On the panel host, for any account including the Owner:

```
# script install
sudo sh -c 'set -a; . /etc/qalaa/qalaa.env; set +a; exec runuser -u qalaa -- qalaa-web reset-password --user NAME'
# Docker
docker exec qalaa qalaa-web reset-password --user NAME
```

It prints a one-time token that expires after one hour. The user opens `/reset-password`, enters it and chooses a new password. An Owner can make the same token for any Admin or Viewer on the Users page ("Reset password"), after confirming with a password or code.

Nothing changes until the token is used. Using it sets the new password, ends every session and revokes the user's API tokens. The second factor stays, so the next sign-in still asks for a code. Both steps are written to the audit log (`user.password_reset`, `user.password_reset_used`). A new token replaces an older one. Disabled accounts and accounts that sign in through the company provider only are refused.

What the host commands cannot do:

- They are not available from the web. Whoever can run them on the host (and reach the database) can lock out any account, so protect the host as you protect the database.
- `reset-2fa` does not reset the password, and `reset-password` does not clear the second factor. If both are lost, run both, and have the user set the new password first: setting it ends the session in which a new authenticator is being set up.
- They do not recover the secret key or an unreadable database. See [Back up the key](#back-up-the-key).

## Uninstall

```
sudo systemctl disable --now qalaa
sudo rm /etc/systemd/system/qalaa.service /usr/local/bin/qalaa-web /usr/local/bin/qalaa-proxy
sudo systemctl daemon-reload
```

This keeps your data. To remove the rest, only after you are sure you do not need it:

```
sudo rm -r /etc/qalaa /var/lib/qalaa
sudo userdel qalaa
```

If you set up [updating from the page](self-update.md), remove it too. Its result folder holds database dumps, with password hashes and sealed secrets:

```
sudo systemctl disable --now qalaa-update.path
sudo rm /etc/systemd/system/qalaa-update.path /etc/systemd/system/qalaa-update.service /usr/local/sbin/qalaa-self-update
sudo rm -rf /var/lib/qalaa-update
sudo systemctl daemon-reload
```

Deleting `/etc/qalaa` deletes the secret key. The panel database is not touched by any of this: drop it in Postgres yourself if you want it gone. Apps already deployed on your servers keep running, because they do not depend on the panel while serving requests.

## Back up the key

`QALAA_SECRET_KEY` seals every secret the panel stores: SSH keys, registry and S3 credentials, webhook secrets. Your database backups hold those secrets only in sealed form. **Without the key a database backup cannot be read, and the key cannot be recovered or regenerated.** A new key does not open the old data.

- Copy the line from `/etc/qalaa/qalaa.env` into a password manager or another safe place that is not the panel server.
- Keep it apart from the database backups. Anyone who holds both can read the secrets.
- Test your recovery path once: restore a backup on a scratch machine with the saved key. The panel has restore drills for this, see [backups.md](backups.md).
