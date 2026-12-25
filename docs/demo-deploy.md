# Hosting the public demo

How to run the read-only demo ([demo.md](demo.md)) on a small VPS behind TLS. The stack is in `deploy/demo/docker-compose.yml`: a Postgres of its own, the panel with `QALAA_DEMO=1`, and a tiny probe container for the health check. A 1 vCPU, 1 GB machine is enough.

## What the stack guarantees

- The database has no published port and sits on an internal network that has no outside route. Only the panel can reach it.
- The panel joins a second network, `qalaa-demo-edge`, for the reverse proxy. It publishes no host port unless you uncomment the loopback example.
- Root filesystem read-only, all capabilities dropped, `no-new-privileges`, memory, CPU and process limits, `restart: unless-stopped`.
- No Docker socket, no SSH key and no agent is mounted. Passwords and the sealing key are Docker secrets read from files. No secret is written in the repository.
- The panel refuses every write and opens no outgoing connection ([demo.md](demo.md)). The compose file is a second wall, not the first.

## 1. Prepare the host

Use a machine that holds nothing else of value. Install Docker with the compose plugin and a TLS reverse proxy. Open only ports 80 and 443 (and SSH from your own address); for example with `ufw`:

```sh
sudo ufw default deny incoming
sudo ufw allow from YOUR_ADMIN_IP to any port 22 proto tcp
sudo ufw allow 80,443/tcp
sudo ufw enable
```

Docker publishes ports around `ufw`. This stack publishes none, which is why that matters.

## 2. Generate the secrets

On the host, in a checkout of this repository, directory `deploy/demo`:

```sh
cd deploy/demo
umask 077
mkdir secrets
openssl rand -hex 24    > secrets/db_password
openssl rand -base64 32 > secrets/secret_key
printf 'postgres://qalaa:%s@db:5432/qalaa_demo' "$(cat secrets/db_password)" > secrets/database_url
chmod 600 secrets/*
```

The password is hex, so it needs no URL escaping. `deploy/demo/.gitignore` excludes `secrets/`: never commit it. The sealing key protects nothing real here, because the demo stores no real secret. Still keep it unique to this host.

## 3. Start it

```sh
export QALAA_VERSION=0.1.0-alpha.2                    # a release tag, never latest
export QALAA_PUBLIC_URL=https://demo.example.com
docker compose up -d
docker compose ps        # db, panel and probe should become healthy
```

The first start of an empty database seeds the sample data. Verify the signature of the image first: [release.md](release.md).

## 4. TLS in front

Put one reverse proxy in front. With Caddy ([install.md](install.md) shows the same idea), either on the host with `ports: ["127.0.0.1:3000:3000"]` uncommented in the compose file:

```
demo.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

or as a container that joins `qalaa-demo-edge` and proxies to `panel:3000`. Either way exactly one proxy must set `X-Forwarded-For`, because the compose file sets `QALAA_TRUST_PROXY=true`; the rate limit of the demo uses that address. Cookies are `Secure`, so plain HTTP will not sign in.

## 5. Verify

```sh
sh deploy/demo/check.sh https://demo.example.com
```

It checks that `/login` answers 200, that a POST to `/servers` and any request to `/servers/key` answer 403, and that the demo banner is on the page. Run it after every update and from a cron job if you want an alert.

## 6. Nightly reset

The panel reseeds itself at 03:00 UTC while it runs in demo mode, so nothing else is needed. To confirm, look at the log the morning after (`docker compose logs --since 24h panel`) and check that the sample data is the same as at first start. As a second layer, a systemd timer can rebuild the whole stack, database included:

```ini
# /etc/systemd/system/qalaa-demo-reset.service
[Service]
Type=oneshot
WorkingDirectory=/opt/qalaa/deploy/demo
Environment=QALAA_VERSION=0.1.0-alpha.2
Environment=QALAA_PUBLIC_URL=https://demo.example.com
ExecStart=/usr/bin/docker compose down -v
ExecStart=/usr/bin/docker compose up -d
```

```ini
# /etc/systemd/system/qalaa-demo-reset.timer
[Timer]
OnCalendar=*-*-* 03:30:00 UTC
[Install]
WantedBy=timers.target
```

`down -v` deletes the database volume. The `secrets/` files stay, so the new database gets the same password. Visitors lose their session at that moment.

## 7. Update

Change `QALAA_VERSION` to the new tag, then `docker compose pull && docker compose up -d`. Migrations run at start. Run `check.sh` again. If an update goes wrong, `docker compose down -v` and start again: there is nothing to keep.

## Never put on the demo host

- Real servers, real hosts or any credential that reaches one.
- SSH keys, an SSH agent, cloud tokens, registry or S3 credentials, SMTP passwords.
- Another database or another application. Do not reuse the Postgres of a real panel.
- The Docker socket, in any container.
- A copy of a real panel's `QALAA_SECRET_KEY` or database.
- `qalaa-proxy`, which dials ACME and managed servers.

## Security checklist

- [ ] Image pinned to a release tag and its signature checked.
- [ ] `secrets/` created with `umask 077`, mode 600, not in git.
- [ ] Only 80 and 443 reachable from the internet; SSH limited to your address.
- [ ] `docker compose ps` shows no published port (or only `127.0.0.1:3000`).
- [ ] `check.sh` passes against the public URL.
- [ ] One proxy in front, TLS on, HTTP redirected to HTTPS.
- [ ] Host patched, automatic security updates on.
- [ ] Reset timer enabled (`systemctl enable --now qalaa-demo-reset.timer`).
