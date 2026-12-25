# What Qalaa runs on your servers

Qalaa installs no agent. The panel opens an SSH connection to a server and runs commands there. This page lists those commands by purpose, the files Qalaa writes, and what it never does. It is meant for people who must decide whether to give the panel an SSH user.

The commands are built in [`crates/qalaa-ssh/src`](../crates/qalaa-ssh/src): `cmd.rs` (deploy), `dbcmd.rs` (managed databases), `stackcmd.rs` (stacks), `backupcmd.rs` (backups and drills), `buildcmd.rs` (builds), `opscmd.rs` (jobs, cleanup, security checks), `monitor.rs` (monitoring) and `adopt.rs`. Every changing value is checked against an allow-list and single-quoted before it reaches a shell word. Tests in those files check that hostile names are refused.

## Before any command

- The panel connects only to a host whose SSH key matches the pinned fingerprint. A server without a pinned key is refused. See [troubleshooting.md](troubleshooting.md#host-key-does-not-match-the-pinned-one).
- The SSH user must be able to use Docker. Docker access is close to root on that server, so use a dedicated user. See [hardening.md](hardening.md).
- Secrets travel on the standard input of the command, never in the argument list.

## Commands by purpose

### Reading the state (no change)

| Purpose | Commands | Who can trigger it |
|---------|----------|--------------------|
| Server status | `docker version --format '{{.Server.Version}}'` | Anyone who can view servers (page load) |
| Monitoring snapshot, once a minute | One script: `head -n1 /proc/stat` (twice, one second apart), `/proc/loadavg`, `nproc`, `/proc/meminfo`, `df -P -k`, `df -P -i`, `docker stats --no-stream`, `docker ps -aq` with `docker inspect`, one health probe per app (see below), and `cat` of the proxy's status file | The monitor worker, not a user. See [monitoring.md](monitoring.md) |
| Health probe | `docker inspect` of the container, then `curl` from the host to the container address and the app's health path | Deploys, restarts and the monitor |
| Container list | `docker ps --format ...` | The **Containers** page ([adopt.md](adopt.md)) |
| Adopt inspection | `docker inspect` and `docker image inspect` of one container (exposed ports, mount paths and image digests). Read only. | Owner and Admin ([adopt.md](adopt.md)) |
| Logs | `docker logs --tail N --timestamps` (also `--since` and `--follow`) | Owner and Admin ([log-search.md](log-search.md)) |
| Disk inventory | `docker system df`, `df -P -k /`, `docker ps -aq` with `docker inspect`, `docker image ls --digests`, `docker volume ls -q -f dangling=true` | Started from the cleanup page by Owner or Admin |
| Security checks | Read-only: `apt-get -s upgrade`, a reboot-required check, `ufw status` and `systemctl is-active` for `ufw`, `firewalld` and `nftables`, `ss -ltnH`, `sshd -T` (with `sudo -n` as a fallback) and a search of the sshd config for `Match` and `Include`, `docker version` | Started from the Security page by Owner or Admin |

### Deploying and running apps

| Purpose | Commands |
|---------|----------|
| Install from a template | `docker buildx imagetools inspect REPO:TAG` to read the digest of the template's pinned tag. A server without the buildx plugin runs `docker pull REPO:TAG`, then `docker image inspect`. Only when the digest field is left empty. |
| Deploy | `docker pull REPO@sha256:...`, then `docker network create qalaa` if it is missing, then `docker run -d --name NAME --network qalaa --restart unless-stopped [--memory ..] [--cpus ..] --label qalaa.managed=true --env-file ... IMAGE` |
| Switch | The proxy routes are written (see files below). Then the old container is stopped with `docker stop -t 30` and removed with `docker rm -f`. |
| Failed deploy | The new container's logs are read, then the new container is removed with `docker rm -f NAME`. The old container is not touched. |
| Restart | `docker restart -t 30 NAME`, then the health probe. |
| Terminal | `docker exec -it NAME sh -c ...` with a fixed inner command that starts `bash` or `sh`. Owner only, with a recent re-authentication. See [roles.md](roles.md). |
| Scheduled job | `docker exec NAME sh -c 'COMMAND'` inside the app's container, with the output cut to the last 64 KiB. The job command is one quoted argument, so it runs inside the container and never in the host shell. |

Who can deploy, restart and run jobs: Owner and Admin. See [roles.md](roles.md).

### Managed databases

`docker run` of the engine image with a named volume, a readiness check with `docker exec`, and `docker volume rm` only when an Owner or Admin ticks the box to delete the data. See [databases.md](databases.md).

### Stacks

`docker compose version`, `docker compose -p qalaa-stack-NAME up -d --remove-orphans` with the re-written compose file on stdin, `stop`, `restart` and `down` of the same project, and `docker ps -a` filtered by the project label to read the state of each service. The secrets are written to a mode-600 file in `/dev/shm` for the duration of the command and removed by a `trap`. See [stacks.md](stacks.md).

### Backups and restore drills

| Purpose | Commands |
|---------|----------|
| Dump a database | `docker exec` of the engine's dump tool in the database container. |
| Dump a volume | `docker run --rm --network none -v VOLUME:/data:ro alpine:3 tar -czf - .`. The app container is paused with `docker pause` for the dump and always resumed with `docker unpause`. |
| Restore | The engine's restore tool in the database container. For a volume: `docker stop` of the app, `docker run --rm -i --network none -v VOLUME:/data alpine:3 ...` to replace the data, then `docker start`. On failure the app stays stopped, because the volume may be half written. |
| Drill | A temporary container named `qalaa-drill-...` restores the copy and is always removed with `docker rm -f -v`. |

Restore is Owner only. See [backups.md](backups.md) and [roles.md](roles.md).

### Builds

On the builder server, in a temporary directory under `/dev/shm` that is deleted at the end: `git fetch` and `git checkout` of the exact commit, `docker login` (password from the standard input), `docker build --pull`, `docker push`, and, for pre-deploy checks, `docker run` of the new image and `docker wait` with a timeout. A check runs the image without network access and without the app's environment. A migration check starts a throwaway Postgres on a temporary internal Docker network (`docker network create --internal`, removed afterwards). It restores `~/.qalaa/dumps/<app>/latest.dump` or `latest.sql` into it first when such a file exists on the builder. See [builds.md](builds.md).

### Cleanup

The panel plans a cleanup from the read-only inventory and then removes exactly the items in the plan:

- `docker rm ID ...` for named container ids (no `-f`, no `-v`).
- `docker rmi sha256:... ...` for named image ids (no `-f`), at most 100 per call.
- `docker builder prune -f --filter until=24h` for build cache older than a day.

A cleanup can never name a volume, and no filter chooses what is removed. Cleanup is on the **Disk cleanup** page of a server, for Owner and Admin.

## Files Qalaa writes on a server

| File | Written by | Mode | Purpose |
|------|------------|------|---------|
| `~/.qalaa/proxy/routes.json` | Domain and deploy changes, through a temporary file and an atomic rename | 600 | The route file the proxy reads. It holds password hashes of basic auth, so only the SSH user can read it. See [domains.md](domains.md). |
| `/dev/shm/qalaa-NAME.env` | Each deploy | 600 | The app's environment. It is on memory-backed storage, is read once by `docker run --env-file`, and is deleted right after, also when the run fails. |
| `/dev/shm/qalaa-build-ID/` | Each build | 600 for the deploy key | Build workspace and the git deploy key. Removed at the end. |

The proxy itself writes `~/.qalaa/proxy/status.json`, which the monitor reads, and `~/.qalaa/proxy/loaded.sha256` (the route file it serves, which the panel reads during a gradual rollout), and keeps its certificates and ACME account in its volume. The panel never writes `~/.qalaa/proxy.env`: that file comes from the install steps in [install.md](install.md).

## What Qalaa does not do

- It never publishes a port to the host from an app container or a managed database. They join the Docker network `qalaa`.
- It never runs `docker system prune`, and never removes a volume during a deploy, a rollback, a restart or a cleanup. The only volume removal is the optional delete of a managed database.
- It never runs a user-supplied command in the host shell. Job commands run inside the app's container, and every other command is built by the panel from validated parts.
- It never changes the firewall, SSH settings, packages or users. The security checks only read.
- It never deploys an image by tag. Deploys use `repo@sha256:...`. A build runs `docker build --pull`, which fetches base images named in your Dockerfile.
- It never puts a secret in a command line. Environment values, registry passwords and keys go through the standard input.

`docker rm -f` is used for containers the panel started itself: the old container after a successful deploy, the new container of a failed deploy, and the temporary containers of builds and drills. It is never used on cleanup targets.

## Where this is tested

- `crates/qalaa-ssh/src/cmd.rs`, `opscmd.rs`, `backupcmd.rs`, `buildcmd.rs` and `monitor.rs` have unit tests that check the quoting, the refusal of hostile names, and that the cleanup commands never force or touch volumes.
- `crates/qalaa-web/tests/ops_guards.rs`, `adopt_guards.rs` and `databases_guards.rs` check who may start these actions.
