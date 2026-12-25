# Moving an app to another server

When a server is retired, full or too small, the Owner can move one app to another server
without losing the app's settings, secrets or domains. A move is a recovery of one app from a
server that is still alive, so it runs on the same checklist as [server recovery](recovery.md).
Only the Owner can do it, with a recent re-authentication, like a restore.

## What it does

App page, **Move to another server**:

1. **Choose.** The new server (another, reachable server) and type the app's name to confirm.
   The page first lists the app's data targets and says what happens to each one, and gives the
   downtime estimate. A managed database cannot be moved this way.
2. **The run.** A queued job on `/recoveries/<id>`, which shows every step as done, failed or
   skipped. The app is reserved: deploys and rollbacks of it are refused until the steps finish.
   1. **Back up** each PostgreSQL target on the old server, so the copy is current. The move
      waits as long as the backup is queued or running.
   2. **Deploy** the app on the new server from the digest it runs now, with its stored env,
      health check and limits. No proxy route points at it yet, and the old copy keeps serving.
   3. **Restore** each PostgreSQL target from the backup of step 1 into the container of the
      same name on the new server.
   4. **Health check** again, now that the data is back.
   5. **Switch.** The app record (and its backup targets) move to the new server, and the new
      server's proxy routes the app's domains. If the proxy fails, the record moves back and the
      app stays where it was.
   6. **Stop the old copy.** It is stopped, not deleted. Remove it yourself once you are sure.
3. A failure in any step before the switch stops the move, marks the rest skipped and leaves the
   app running on the old server, untouched. Start and finish are audited (`app.move_start`,
   `app.move_finish`), as are the proxy change and each restore.

A stopped panel takes the run up again on start, like a recovery: a step it left running is
failed (`interrupted`) and the remaining steps are skipped.

## What the panel does not do

- **DNS.** The panel does not control DNS. The domains answer from the new server once their
  records point at it, so point each record there after the move. Until then the old server,
  whose copy is stopped, cannot serve them.
- **Writes after the backup.** Anything written between the backup and the switch is lost. For
  exact data put the app in maintenance mode first.
- **Data other than PostgreSQL.** Volumes and MySQL are listed as not copied, and their
  backup targets are switched off after the switch so that backups of empty data cannot
  replace the good ones. Switch them on again once you have moved the data. The app is
  deployed with its volume mounts, so it starts with empty volumes on the new server: copy
  that data by hand. The page lists every volume and asks you to confirm this before the move.
- **Containers the panel does not manage.** A PostgreSQL target is restored into the container
  of the same name on the new server. If it does not exist there, the restore fails and the app
  stays on the old server.
- **Managed databases.** They are not moved with this page.
- Only one recovery or move runs at a time.

## Drill against test servers

Use two test servers and a throwaway app, never production.

1. Add `old-test` and `new-test` to a test panel. On `old-test` create an app with a health
   check and a verified domain, and a PostgreSQL container with a backup target (storage
   configured). Create the same container name on `new-test`.
2. Move the app to `new-test`. Check that the checklist ends with every step done, the app
   answers from `new-test` once the domain points there, and the data is restored.
3. Failure path: create a second throwaway app on `old-test` with its own PostgreSQL container
   and backup target, but do not create that container on `new-test`. Move it to `new-test`.
   The restore must fail, the app must still run on `old-test`, its record must still say
   `old-test`, and its domain must still be served from there.
