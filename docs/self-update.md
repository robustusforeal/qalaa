# Updating the panel from its own page

Settings, Panel update (Owner only) shows the running version, the latest release of the
project with its release notes, and a button that asks the host to install it. The panel
itself never replaces its own program. It writes a small request file, and a script that
systemd runs as root on the host does the work.

## What the panel does

- It reads the release list from `QALAA_UPDATE_URL` (default: the GitHub releases list of this
  project). Only that address is fetched, only over `https`, only to public addresses, with no
  redirects, a size cap and a time limit. `off` turns the check off. The list is fetched in
  the background and kept for an hour, so no page waits for the network.
- Pre-releases are offered only when the Owner ticks "Offer pre-releases" on the page.
- The release notes are shown as plain text, escaped.
- The checksum of the archive comes from the release data of the same list (the `digest` of
  the asset `qalaa-X.Y.Z-linux-<arch>.tar.gz`). A release without it cannot be installed from
  the page.
- A request that the host has not taken after 5 minutes is reported on the page and can be
  cancelled there.
- "Update now" writes `request` into `QALAA_UPDATE_DIR` (default `/var/lib/qalaa/update`) and
  records `update.request` in the audit log. The request holds the version, the archive name
  and its sha256, built by the panel from the saved release list, never from the form.
- The page shows the last result the script wrote, with the path of the database backup.

## What the script does

`scripts/qalaa-self-update.sh` runs as root, once per request, and takes nothing on trust:

1. Reads and removes `request`, and checks every field again (version, tag, archive name for
   this CPU, sha256). The request is refused if it names the version that is already running.
2. Backs up the panel database with `pg_dump` to
   `<result dir>/backups/qalaa-<time>-before-<version>.dump` (mode 600, in a root-owned folder).
   If the backup fails, nothing else happens.
3. Downloads the archive and `SHA256SUMS` from the GitHub release of that tag over `https`,
   and refuses the archive unless its sha256 equals both the request and the release list.
   When `cosign` is installed it also checks the signature of `SHA256SUMS` against the release
   workflow of that tag and stops if that fails. Without `cosign` the update goes on and the
   page says the signature was not checked; set `QALAA_REQUIRE_COSIGN=1` in
   `/etc/qalaa/update.env` to refuse instead.
4. Unpacks it, runs the new `qalaa-web --version` and checks it names the requested version.
5. Keeps the old `qalaa-web` and `qalaa-proxy`, then replaces them with an atomic rename each.
6. Restarts the `qalaa` unit and polls `qalaa-web --healthcheck` (the `/healthz` route) for up
   to a minute.
7. If the new version is not healthy, stops it and compares the number of applied migrations
   with the count taken at the backup. If it changed (or cannot be read), restores the database
   from the backup with `pg_restore` and `psql` (tables that only the new version created are dropped), because an older program cannot start on a database that
   a newer one migrated; writes made since the backup are lost. Then it puts the old programs
   back, starts the service and checks again.
   After a successful update only the newest 5 database dumps are kept (`QALAA_UPDATE_KEEP` in
   `/etc/qalaa/update.env` changes that).
8. Writes `result` (status, version, reason code, backup path, time) for the page.

The panel's own user cannot make the script write outside its result folder: the result and
the backups live in a folder owned by root, apart from the folder the panel writes to.

## Install on the host

`install.sh` does not set this up. Until you do, the page says that no update script is
installed and offers no button. The files are in the release tarball (and in the
repository): unpack it and run these from its folder, as root.

```sh
install -m 0755 scripts/qalaa-self-update.sh /usr/local/sbin/qalaa-self-update
install -d -o qalaa -g qalaa -m 750 /var/lib/qalaa/update
install -d -o root -g root -m 755 /var/lib/qalaa-update
install -m 0644 deploy/systemd/qalaa-update.path deploy/systemd/qalaa-update.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now qalaa-update.path
```

The path unit watches the default request folder. With another `QALAA_UPDATE_DIR`, override it:
`systemctl edit qalaa-update.path` and write
`[Path]`, an empty `PathExists=` line, then `PathExists=<your folder>/request`.

The script needs `curl`, `tar`, `sha256sum`, `install` and `pg_dump`, `pg_restore` and `psql` (the PostgreSQL client,
version equal to or newer than the server). It reads `QALAA_DATABASE_URL` (or the file named by
`QALAA_DATABASE_URL_FILE`) and `QALAA_BIND` from `/etc/qalaa/qalaa.env`. To use other paths, put
`QALAA_UPDATE_DIR`, `QALAA_UPDATE_RESULT_DIR`, `QALAA_ENV_FILE`, `QALAA_BIN_DIR` or
`QALAA_SERVICE` in `/etc/qalaa/update.env`; the panel must be given the same `QALAA_UPDATE_DIR`
and `QALAA_UPDATE_RESULT_DIR`. See [configuration.md](configuration.md).

## When the rollback fails

The page shows "failed" with the path of the backup, and the database is as the new version
left it (the restore is one transaction and changed nothing). The old programs are back in
place but may refuse to start on it. On the host, as root:

1. Read why: `journalctl -u qalaa-update -u qalaa`.
2. Restore the backup into an empty database, as in [backups.md](backups.md), and point
   `QALAA_DATABASE_URL` at it; or install the new programs again and fix what made them fail.
3. Start the panel: `systemctl start qalaa`.

## Limits

- The Docker image has no host to restart: update that install by pulling the new image.
- The script refuses only the version that is already running; it does not compare orders, so
  an Owner can install an older release on purpose. The page itself offers newer ones only.
- The database URL is split into `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE` and
  `PGSSLMODE` in the environment of the `pg_dump` process only, so the password is not in the
  process list. Only the `postgres://user:password@host:port/db?sslmode=...` form is read;
  other query options are ignored.
- While the script runs, it keeps an `active` file in the result folder, and the panel
  accepts no new request until it is gone (a file older than 30 minutes is taken as a crashed
  run). A failure while replacing the two programs restores the ones already replaced and is
  reported as `install_failed`. The original programs stay in `<result dir>/previous` until the
  next update. Restoring the database from the backup in any other case is manual: see
  [backups.md](backups.md).
