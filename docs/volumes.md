# App volumes

An app can mount named Docker volumes, so its data (uploads, a SQLite file, a CMS) survives
every deploy and rollback. Without a volume the container is replaced on each deploy and its
files are lost.

The code is in [`crates/qalaa-core/src/volumes/mod.rs`](../crates/qalaa-core/src/volumes/mod.rs) (validation),
[`volumes/store.rs`](../crates/qalaa-core/src/volumes/store.rs) (storage),
[`crates/qalaa-ssh/src/cmd.rs`](../crates/qalaa-ssh/src/cmd.rs) (the `docker run` command) and
[`crates/qalaa-web/src/web/apps/volumes.rs`](../crates/qalaa-web/src/web/apps/volumes.rs) (the app page).

## How it works

- On the app page, "Data volumes" lists the volumes with their size (read from the server when
  the page opens; "Unknown" when the server does not answer in five seconds). Owner and Admin add
  and detach volumes.
- A volume has a short name (lowercase letters, digits and hyphens, at most 30) and an absolute
  path inside the container. Its Docker name is always `qalaa-<app>-<name>`.
- Every deploy and rollback runs `docker volume create` (a no-op when it
  exists) and then `docker run ... -v qalaa-<app>-<name>:<path>`. The volume exists before the
  container starts and is never replaced, so the data is kept across a rollback.
- A change to the list applies from the next deploy.
- An app can have at most 8 volumes. Two volumes of one app cannot sit inside each other.
- One volume belongs to one app: the Docker name is unique in the panel, so a second app cannot
  mount it.

## What is refused

Only a name and a container path exist. There is no way to give a host path or a bind mount.
The path must be absolute, made of letters, digits, `.`, `-`, `_` and `/`, with no `..`, no
empty segment and no trailing slash. These are refused: `/`, and anything under `/proc`, `/sys`,
`/dev`, `/run` and `/var/run` (so the Docker socket cannot be mounted). The SSH layer checks the
volume name and the path again before they reach a shell.

## Detaching and deleting

"Detach" only forgets the mount; the data stays on the server and is mounted again if you add a
volume with the same name later.

"Delete this app" (Owner and Admin) asks to type the app name. The data is kept by default: the
running container is removed and the volumes stay on the server. Tick "Delete the data too" to
remove the volumes as well. A running deploy or a domain still attached to the app blocks the
delete. Both choices are written to the audit log (`app.delete`).

## Audit actions

`app.volume_add`, `app.volume_remove`, `app.delete`. See [audit-actions.md](audit-actions.md).

## Limits

- Backups of app volumes are not part of this feature. Back up databases with the backup page.
- The size comes from `docker system df -v` and can lag a little behind the real use.