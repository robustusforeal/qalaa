# Recovering a lost server

When a server is lost, the Owner can bring its apps back on another server from what the panel
already holds: the app records (settings, sealed secrets, domains, the image digest each app
last ran) and the stored backups of its databases and volumes. Nothing new is backed up for
this. Only the Owner can do it, with a recent re-authentication, like a restore.

## What it does

Servers page, **Recover on another server** on the lost server's row:

1. **Choose.** The new server (another, reachable server) and a recovery point in UTC
   (`YYYY-MM-DD HH:MM`, empty means now, never in the future).
2. **Read the plan.** For every app on the lost server, and for each of its PostgreSQL and
   backup targets, the newest succeeded backup that finished at or before the point.
   A target with no such backup is listed as **data will start empty**. MySQL and volume
   targets are listed the same way: the panel does not restore MySQL, and an app is deployed
   again with its volume mounts, so its volumes start empty: restore a volume by hand from the
   backups page after the run. Volumes without a backup target are listed too, and you confirm
   that this data will not be there before the run starts. Databases created by the
   panel come first, so the apps that use them find them there.
3. **Confirm.** Type the lost server's name. If the plan changed since you read it (an app
   added, a target changed, a backup pruned), the panel refuses and you read the plan again.
   Nothing runs before this step. The chosen backups are kept from retention until restored,
   and the app is reserved: deploys and rollbacks of it are refused until its steps finish.
4. **The run.** A queued job, one app at a time. For each app:
   1. move the app record (and its backup targets) to the new server;
   2. deploy it there from the digest it last ran, with its stored env, health and limits.
      A managed database is created again with its own sealed password. No proxy route points
      at the app yet;
   3. restore each database from the planned backup;
   4. check the app's health again, now that its data is back;
   5. only then switch its domains: the new server's proxy is updated to route them.
5. **The checklist** (`/recoveries/<id>`) shows every app and step as done, failed or skipped,
   with the error code. A failed step stops that app, marks its remaining steps skipped and
   leaves its domains untouched. The run goes on with the next app. Start and finish are
   audited (`recovery.start`, `recovery.finish`), as are each restore and each proxy change.

A stopped panel takes the run up again on start: a step it left running is failed
(`interrupted`), apps that were finished stay finished, apps that had not started run.

## What the panel does not do

- **DNS.** The panel does not control DNS. Domains stay marked verified, and the new server
  routes them once the app is healthy, but traffic and the TLS certificate follow DNS: point
  each domain's record at the new server yourself after the run.
- **Data the backups do not hold.** Anything written after the chosen backup is lost.
  Containers that are not apps in the panel (for example a database container you started by
  hand) are not recreated, so a restore into them fails and the app is marked failed.
- **Scheduled backups** of the moved targets are held back six hours, so none is taken of
  data that is not restored yet. A target whose data was not restored on the new server (a
  volume, MySQL, no backup at the point, or a failed restore) is then switched off, so backups
  of empty data cannot push the good copies out of retention. The checklist page names those
  targets. Fix the data by hand, then switch each target on again on the backups page. Apps
  left on the lost server are not touched: run the recovery again for them.
- The lost server is not removed. Remove it from the Servers page once nothing is left on it.
  If some apps will never be moved, the Owner can use **Forget** there: it removes the server
  and every app, database and stack on it from the panel without contacting it, after its name
  is typed. Containers, volumes and DNS records that still exist are left as they are, and
  backup records stay unless the box to delete them is ticked.

## Drill against a test server

Do this before you need it. It uses two test servers and a throwaway app, never production.

1. Add two test servers to a test panel: `lost-test` and `new-test` (a small VPS each, with
   Docker, added the usual way).
2. On `lost-test`, create a PostgreSQL database in the panel and an app with a verified domain
   and a health check. Write a recognisable row into the database.
3. Configure backup storage, add a backup target for the database (and one for a volume if you
   use one) and run **Back up now** until each has a succeeded backup. Note the time.
4. Simulate the loss: power `lost-test` off (or block it at the firewall). Do not remove it.
5. Open Servers, **Recover on another server** on `lost-test`. Choose `new-test`, leave the
   point empty, read the plan and check that your backup is the one listed for the database.
6. Confirm with the name `lost-test`. Watch the checklist: the database is created and
   restored first, then the app is deployed, restored, health checked and its domain switched.
7. Verify: the row is in the restored database on `new-test`, the app answers its health
   path from `new-test`, and, after you point the DNS record of the test domain at `new-test`,
   the domain serves the app.
8. Also try the failure paths. The apps now live on `new-test`, so for each one start again
   from a fresh `lost-test` app: recreate the throwaway database and app on `lost-test` as in
   steps 2 and 3 (or run a second test pair). Then (a) run the recovery with a recovery point
   before the first backup (the plan must show **data will start empty**), and (b) delete the
   backup from the object store first (that app must be marked failed and its domain left
   alone). Reading the plan on a server with no apps only says that nothing is there to recover.
9. Clean up: remove the test apps, then both test servers.

Record the date and the result of each drill; repeat it after any change to the backup storage.
