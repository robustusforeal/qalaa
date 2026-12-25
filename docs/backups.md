# Scheduled backups, restore drills and audit export

Phase 2b. The panel copies databases and volumes on a schedule, encrypts the copy before it
leaves the panel, stores it in an S3-compatible bucket, and proves with a restore drill that
the copy can be used. It also archives the audit log.

```
tick (every minute)
  -> due targets get a row in `backups` (status due), their next run moves forward
  -> a worker claims a due row (UPDATE ... WHERE status = 'due' ... SKIP LOCKED)
  -> SSH: docker exec <db container> pg_dump -Fc | mysqldump | tar of a named volume
  -> the stream is encrypted in 1 MiB frames and uploaded in 8 MiB parts (multipart)
  -> row records size, SHA-256 of the stored object and timings, or the failure
  -> only after a success: backups beyond the retention count are deleted
restore drill (weekly by default, or the button)
  -> download, check the SHA-256, decrypt, stream into a throwaway container
     (no network, no password, no published port), count rows, remove the container
audit export (daily)
  -> rows since the last export -> JSONL -> gzip -> header with the previous file's hash
  -> encrypt, upload to audit/, read back and verify, then prune old rows
```

Deleting an app, stack or database keeps the records of its finished backups under
**Backups of deleted items**, where the Owner can download them, unless the box to delete
them is ticked on the confirmation page. The files in the bucket are not touched either way.

## Set-up

1. **Storage** (*Backups*, then *Settings*). Endpoint (`https://host[:port]`), region,
   bucket, the access key and the secret key. The keys are sealed with the panel key and
   never shown again; leave them empty on a later save to keep them. The endpoint must be
   HTTPS, must not resolve to a loopback, link-local or metadata address, is resolved once
   and pinned for the connection, and redirects are not followed. Turn on *path-style*
   for most self-hosted stores (MinIO and similar). Once backups are stored, changing the
   endpoint or bucket asks for a confirmation: the old objects stay where they are, restore
   and download stop working for them unless you copy them (same keys) to the new bucket,
   and retention no longer deletes their records. Switching back makes them normal again.
2. **A target** per database or volume: the app, the server, and one of
   * PostgreSQL: container, database, user. Runs `pg_dump -Fc` inside the container, which
     must accept local connections for that user without a password (the default of the
     official image).
   * MySQL: container, database, user, and the *name* of the variable inside the container
     that holds the password (for the official image, `MYSQL_ROOT_PASSWORD`). Only the name
     is sent; the shell inside the container reads the value. No password is in any
     command line.
   * Docker volume: the volume name. Archived read-only with `tar` in a helper container
     (`alpine:3`, which is pulled the first time). See *Volumes* below.

   Each target has a schedule (daily at an hour and minute, or hourly at a minute, all UTC)
   and a retention count (1 to 365). A new target first runs at its next slot.
3. **Restore drills** per target: every N days (default 7), on the target's server or on
   another one, with a database image (default `postgres:16-alpine`; use the same major
   version as the source) and an optional table whose rows are counted. Without a table the
   drill passes when at least one user table was restored. A volume drill passes when the
   archive lists at least one entry.

## What is guaranteed

* **The bucket never sees plaintext.** The stream is encrypted with the panel key
  (`QALAA_SECRET_KEY`, AES-256-GCM, a random nonce per 1 MiB frame). The associated data of
  every frame holds the backup id, the frame number and a last-frame flag, so frames cannot
  be reordered, cut short or moved to another backup. **Losing `QALAA_SECRET_KEY` makes every
  backup unreadable: keep a copy of it apart from the panel.**
* **A backup is one complete object or nothing.** A failed dump or upload aborts the
  multipart upload; no object is stored. An empty dump is a failure.
* **The checksum** is the SHA-256 of the stored (encrypted) object, kept in the database
  and checked on every download and drill, before the data is trusted.
* **One job per target.** A unique index allows at most one waiting or running backup and
  one drill per target, whether the schedule or a button asked.
* **Retention deletes only after a success**, so a run of failures never shrinks the history.
  An object that cannot be deleted yet (Object Lock) is retried after the next success.
* **A drill never touches the live database**: it runs in its own container with no
  network and removes it afterwards, on every path.
* **Failures** (backup, drill, audit export) send the existing alert mail (one per target
  per 10 minutes), are audited, and show on the page with a code. A failed or interrupted
  **restore** always sends one, with the app, the safety backup and that the app may be stopped.

Download of a decrypted backup is **Owner only** and is audited before the first byte. Owner
and Admin can change settings and start jobs; Viewer can read.

## Restore into the live database

On the backups page the Owner can restore a succeeded **PostgreSQL** backup into the live
database it was taken from (the Restore link on the backup's row). MySQL backups restore the same way,
with the differences under *MySQL* below. Volume backups restore too, see *Volumes*.

1. **Confirmation page**: names the app, database, backup time and size. The Owner must
   type the app name exactly. The page needs the CSRF token and a re-authentication in the
   last five minutes (the same code or password prompt as the terminal; the Owner is asked
   first if the last one is older). Admin and Viewer get 403.
2. **Safety backup**: a fresh backup of the current data is taken and recorded as a normal
   manual backup. If it fails, the restore stops with `safety_failed` and nothing is changed.
3. **Verify before touching anything**: the stored object is read end to end first
   (checksum and every encrypted frame). A backup that fails this is never sent to the
   database (`backup_corrupt`).
4. **Restore**: `pg_restore --clean --if-exists --single-transaction --exit-on-error`
   streams the decrypted dump into the target's container. It is one transaction: any error
   leaves the database as it was.

One restore runs per target at a time. The restore and its safety backup are created in one
transaction, and the unique "one active job per target" indexes make a second restore, a
manual backup or a scheduled backup of that target wait. The status page (`/backups/restores/<id>`)
refreshes by itself while the restore runs and shows the outcome. Start, end and outcome are
stored in the `restores` table (migration `0016_restores.sql`) and audited
(`backup.restore_start`, `backup.restore_finish`).

To undo a restore, restore the safety backup it took (the newest manual backup of the target
before the restore). Limits: the app is not stopped, so writes that arrive during the restore
are lost or may fail; stop the app first if that matters. Data written after the backup is
lost. If the panel stops mid-restore, the job is marked `interrupted`; the database is
either untouched or fully restored, never half.

## MySQL

A restore has the same confirmation, re-authentication, safety backup and checks, then streams
the dump into `mysql --binary-mode` inside the database container. MySQL commits table changes
as it goes, so it is **not** all or nothing: a failed restore can leave the database half
restored, and the safety backup is the way back. Tables created after the backup stay. Retention
counts the safety backup like any other, so restore it before newer backups push it out.

A MySQL restore drill loads the dump into a throwaway `mysql:8.4` container with no network
(use the source's major version) and counts the rows of the configured table, or the number of
tables. Write the table name without a database. A target added before drills existed has no
scheduled drill: turn it on from the target's *Edit* page, or use *Drill now*.

## Volumes

A volume target archives one named Docker volume of an app (uploaded files and other data
outside the database). Each volume has its own schedule, retention count and drill, and is
encrypted, uploaded, audited and alerted on like a database backup. The archive is made on
the server by a throwaway container (no network) that mounts the volume read-only, so no
plaintext touches the panel's disk. A backup or restore first checks that the volume exists
and fails with *volume not found* if it does not: Docker would otherwise create an empty one.

* **Consistency.** Per target, *Pause the app while a volume is copied* runs `docker pause`
  on the app's current container (read when the job runs, so it follows deploys) and
  `docker unpause` on every way out. The resume is a shell `trap` on the server, so it also
  runs if the SSH connection drops. If the app has no container, or is already paused, the
  backup fails instead of silently copying a live volume. Without the setting the copy is
  taken from a running app and **may be inconsistent**; the targets table and the form say so.
  Pausing freezes the app for the whole copy, so use it for volumes that are small enough.
* **Restore** (Owner only, same confirmation, re-authentication and safety backup as a
  database restore): the app container is stopped, the volume contents are deleted, the
  archive is extracted into the volume, and the app is started again **only if that worked**.
  If the restore fails the app stays stopped, because the volume may be half written; restore
  the safety backup (the newest manual backup of the target) to go back. Unlike the database
  restore it is not all or nothing, and ownership and permissions are kept but extended
  attributes and ACLs are not. The app is down for the length of the restore.
* **Drill.** The archive is downloaded, checked against its SHA-256, decrypted and read
  through `tar -tz` in a throwaway container; it passes when the archive lists at least one
  entry. It does not extract into a scratch volume.

## Audit export and retention

The names of the rows the panel writes are in [audit-actions.md](audit-actions.md).

Once a day, audit rows that are at least five minutes old and newer than the last export go
into `audit/<day>-<first id>-<last id>.jsonl.gz.qbk`. The file is a gzip of JSON lines; the
first line is a header with the id range, the row count and `prev_sha256`, the SHA-256 of the
previous file (all zeros for the first). Removing or changing a file breaks every later link.
Each file is encrypted like a backup, uploaded, read back and checked against its hash and
header, and only then marked verified.

Rows older than 365 days leave the database in a separate step, through the function
`audit_prune_exported(365)`. It refuses to delete anything that is younger than 365 days or
not inside a verified export (with every earlier export verified too), and it writes its own
`audit.prune` audit row. This is the only delete path: the `audit_log` trigger still rejects
every other `UPDATE`, `DELETE` and `TRUNCATE`. The application database role should have no
`DELETE` privilege on `audit_log` and only `EXECUTE` on that function: see
[hardening.md](hardening.md#a-restricted-database-role).

**For the archive to be immutable, turn on Object Lock or versioning on the bucket.** If
Object Lock is enabled on the bucket, enter the retention days in the storage settings and
Qalaa asks for it (governance mode) on every backup and audit file. Without it, whoever holds
the store keys can delete files. Also add a lifecycle rule that expires incomplete multipart
uploads, because an upload cut off by a crash leaves its parts behind.

## The panel's own database

The scheduled backups above cover your apps and their databases. They do not cover the panel's own Postgres database, which holds users, servers, apps, domains, deployments, settings and the audit log. Back it up yourself.

> **Untested.** These steps were written from the code and from the Postgres manuals. They were not run against a scratch database for this page. Run them once against a scratch database before you rely on them, and fix this page if a step differs.

**What goes together.** The database holds secrets sealed with `QALAA_SECRET_KEY`. A dump is useful only with the key that sealed it. Keep a copy of the key apart from the dump (see [install.md](install.md#back-up-the-key)). A dump restored with a different key starts, but every sealed value fails to open: see [troubleshooting.md](troubleshooting.md#the-secret-key-is-lost).

**Back up.** Run it as a database user that can read every table. Use the custom format, so you can restore selectively and in parallel.

```
pg_dump --format=custom --no-owner --file=qalaa-$(date +%F).dump "$QALAA_DATABASE_URL"
```

Keep the file where the panel host cannot delete it, and encrypt it if it leaves the host: it holds sealed secrets, password hashes and the audit log. Do not store the key in the same place.

**Restore into an empty database.** Create a new database and a role for the panel, then:

```
pg_restore --no-owner --exit-on-error --single-transaction --dbname="$NEW_DATABASE_URL" qalaa-2026-12-17.dump
```

Then set `QALAA_DATABASE_URL` to the new database, set `QALAA_SECRET_KEY` to the key that was in use when the dump was taken, and start the panel.

**What happens at start.** The panel runs the migrations at every start (`qalaa_core::db::migrate`). A dump taken from an older release is upgraded by the migrations that are missing. Use the same release as the dump, or a newer one. A panel older than the dump does not know the later migrations and should not be pointed at it.

**The audit log.** The table `audit_log` rejects `UPDATE`, `DELETE` and `TRUNCATE` with a trigger (migration `0001`). A restore into an empty database only inserts rows, so the trigger does not stop it. Do not restore into a database that already has audit rows: the log cannot be emptied or changed, so the old rows would stay. Restore into a new database and keep the old one until you have checked the result.

**What the restore does not bring back.** Containers, volumes, images and files on your servers (see [what-runs-on-your-servers.md](what-runs-on-your-servers.md)), and the panel's SSH private key file at `QALAA_SSH_KEY_PATH`. Back up that key file too. Without it the panel cannot connect to the servers until you create a new key and authorize it on each one. The pinned host keys are in the database and come back with it.

**After the restore.** Open the server list: every server should show its status. Open the Activity page and check that the newest rows are there. Run a restore drill from the backups page.
## Limits that are real

* The in-process tick means one panel instance. Two instances would not run a job twice
  (the claims are in Postgres) but this is not tested as a deployment.
* A row that is slow to commit (more than five minutes after it started) could be missed by
  the export and then pruned. The audit writes are single statements, so this should not happen.
* Dumps are streamed, not resumable: an interrupted dump starts again from the beginning.
* The MySQL dump is not compressed. It holds no stored procedures or events.
* A paused app is frozen, not quiesced: files held open with unflushed buffers inside the app
  are copied as the kernel sees them. Stop the app first if that matters.
* `pg_dump` and `pg_restore` versions must be compatible: use a drill image of the same
  major version as the database.
* The restore drill proves the dump restores and has rows. It does not prove the data is
  right.

To bring every app of a lost server back on another server from these backups, see
[recovery.md](recovery.md).
