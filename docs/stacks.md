# Stacks

A stack runs several services from one compose file on one of your servers: for example a web app, a worker and a cache. The panel checks the file, keeps its own copy, and runs it with `docker compose` on the server. This page says what a stack can hold, what is refused, how secrets and domains work, and what a deploy does.

The code is in [`crates/qalaa-core/src/stack/mod.rs`](../crates/qalaa-core/src/stack/mod.rs) (the checks), [`crates/qalaa-core/src/stack/store.rs`](../crates/qalaa-core/src/stack/store.rs), [`crates/qalaa-web/src/web/apps/stacks.rs`](../crates/qalaa-web/src/web/apps/stacks.rs) and [`crates/qalaa-ssh/src/stackcmd.rs`](../crates/qalaa-ssh/src/stackcmd.rs).

## Requirements

The server needs the Docker Compose plugin (`docker compose version` must work). A deploy on a server without it ends with the message "This server has no docker compose plugin".

## Create a stack

1. Sign in as an Owner or Admin and open **Stacks**, then **Create a stack**.
2. Pick a server, a name (the app name rules: 40 characters at most, starting with a letter) and paste the compose file.
3. The panel parses the file and checks every key. A refused file shows the reason and the place of the key, for example `services.web.privileged`, and nothing is stored.
4. A good file is stored **as the panel re-wrote it** (sorted, in the long form of mounts and variables), not as pasted. Comments are lost. That re-written file is also what `docker compose` runs. The check runs again before every deploy.

A stack is hidden from the **Apps** list. It has its own page with the services, the file, the secrets and the domains. Only a stack created from a pasted file is supported today; a compose file kept in a git repository is not (see Not included).

## What a file may hold

The checks are an allow-list: a key that is not named here is refused, not ignored.

| Level | Allowed keys |
|-------|--------------|
| File | `services`, `volumes` (names only), `version` (dropped), and `x-` keys (dropped) |
| Service | `image`, `entrypoint`, `command`, `working_dir`, `user`, `restart`, `read_only`, `expose`, `environment`, `healthcheck`, `depends_on`, `volumes` |

Service names use lowercase letters, digits and `-`, start with a letter and have 30 characters at most. A file has 1 to 20 services and 64 KiB at most. YAML anchors and `<<` merge keys are resolved before the check, so a forbidden key that arrives through a merge is refused too.

Always refused, each with its own message:

| What | Keys |
|------|------|
| Control of the host | `privileged`, `cap_add`, `devices`, `security_opt`, `userns_mode`, `pid`, `ipc` |
| Networks | `network_mode` (any value, so `host` and `container:` are both refused), `networks` |
| Published ports | `ports`. A stack publishes nothing on the host; a domain is routed to a service through the proxy instead. `expose` is allowed. |
| Building | `build`. A stack runs ready images. |
| Secret files | `env_file`. Use the app secrets (below). |
| The Docker socket | any bind mount whose source holds `docker.sock` |
| Host folders | any bind mount whose source is not inside `/srv/qalaa/stacks/NAME` (NAME is the stack name). A `..` in the path, a relative path and `~` are refused. |

Other rules:

- Mount targets inside the container follow the rules of [volumes](volumes.md): an absolute plain path, never `/`, `/proc`, `/sys`, `/dev`, `/run` or `/var/run`.
- Mounts are written as `source:target[:ro]` or in the long form with `type`, `source`, `target` and `read_only`. Only `bind` and `volume` types exist. A named volume is declared for you if the file does not declare it, and a top-level volume can not set a driver, options or `external`.
- `restart` is one of `no`, `always`, `unless-stopped`, `on-failure` or `on-failure:N`.
- `depends_on` names other services of the same stack, with the conditions `service_started`, `service_healthy` or `service_completed_successfully`.
- A dollar sign is allowed only in an `environment` value. Anywhere else write `$$` for a literal dollar sign. This keeps a secret from changing a path, an image or a mount after the checks.

## Secrets

The file holds no secret. Write a variable in an `environment` value, and set its value under **Secrets** on the stack page. These are the same encrypted app secrets as for any app (sealed with `QALAA_SECRET_KEY`), and the page shows only their names.

```yaml
services:
  db:
    image: postgres:17
    environment:
      POSTGRES_PASSWORD: ${DB_PASSWORD}
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      - DB_PASSWORD        # same as DB_PASSWORD: ${DB_PASSWORD}
```

A deploy is refused, before anything runs, if the file uses `${NAME}` (without a default such as `${NAME:-x}`) and no secret `NAME` is set. The secrets reach the server on the SSH stdin and are written to a mode-600 file on the server's memory-backed `/dev/shm`. A shell `trap` removes the file however the script ends. They are in no command line and in no file of the stack. A secret that holds a single quote, a line break or a NUL can not be passed this way and the deploy is refused.

## Deploy, restart, stop, remove

| Action | What runs on the server |
|--------|-------------------------|
| Deploy | `docker compose -p qalaa-stack-NAME up -d --remove-orphans`, with the re-written file on stdin |
| Restart | `docker compose -p qalaa-stack-NAME restart` |
| Stop | `docker compose -p qalaa-stack-NAME stop` |
| Remove | `docker compose -p qalaa-stack-NAME down --remove-orphans`, and `--volumes` only if you tick the box |

**Redeploy recreates only the changed services.** That is what `docker compose up -d` does: it compares the configuration of each service with its running container and recreates only the ones that differ, and leaves the others running. The panel writes the same bytes for the same input, so a service you did not touch is not recreated. A service removed from the file is removed (`--remove-orphans`). A secret change counts as a change of the services that use it.

After `up` the deploy waits, up to 3 minutes, until every service is running, and healthy where it has a `healthcheck`; a service that runs once and exits 0 is fine. Otherwise the stack is marked **Failed** with the service name and the end of its log, secrets removed.

A change to the file, to the secrets or to the domains applies at the next deploy. The state shown for each service is read from the server (`docker ps`), so it is the real state, not the last result of a deploy. Only one deploy of a stack runs at a time. The pull of images can take a while: the deploy runs in the background and the page shows **Deploying** until it ends.

Removing a stack asks you to type its name. Named volumes and the files in `/srv/qalaa/stacks/NAME` stay on the server unless you tick the box (and the files are never deleted by the panel).

## Logs

Each service has a **Logs** link with its last 200 lines. Logs can hold secrets the service printed, so only the Owner and Admin can open them, and every view is audited (`logs.view`, with the stack and the service, never the text).

## Domains

Add a domain on the stack page like for an app, and choose the **service** and its **port**. The domain follows the usual steps (DNS check, certificate, access rules): see [domains.md](domains.md). It is routed once a deploy succeeds, and stays routed while the stack redeploys, also when that redeploy fails; stopping the stack removes the route.

How it is wired: the panel gives every container a fixed name, `qalaa-stack-NAME-SERVICE`. A service that has a domain also joins the `qalaa` Docker network, which the proxy uses, when the file is deployed. **Redeploy after adding or removing a domain** so the service joins (or leaves) that network. A service without a domain is reachable only by the other services of its own stack, by service name.

## Audit

`stack.create`, `stack.update`, `stack.deploy`, `stack.deploy_finish`, `stack.stop`, `stack.restart` and `stack.remove`, with the resource `stack:<id>`. Domains use the usual `domain.*` actions and secrets the usual `app.secret_*` actions. The file text and secret values are never written to the log. See [audit-actions.md](audit-actions.md).

## Not included

- A compose file read from a git repository. Pasting is supported; fetching the file from git, with the commit shown, is a follow-up.
- A deploy history table, rollback and approval rules for stacks. A stack has the state of its last run only.
- Backups of the volumes of a stack, and recovery of a stack onto another server.
- Image pinning by digest. An image may use a tag; pin a digest in the file if you need the same image every time.

## Earlier files

The panel keeps the compose file of the last 10 successful deploys of a stack. The stack page
opens one of them in the editor; save it and deploy as usual. Secrets and volumes are not
versioned.
