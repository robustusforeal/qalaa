# Automatic rollback after a deploy

A bad release is often visible within minutes. With automatic rollback the panel watches the new
version for a set time after a deploy, and if too many of its health probes fail it deploys the
previous good version again and sends an alert.

## Setting it up

App page, **Automatic rollback** (Owner and Administrator). It is off by default, per app.

- **Watch time** after a successful deploy: 120 to 3600 seconds (default 300; the monitor probes once a minute, so a shorter watch could not collect enough probes).
- **Failed health probes** that trigger the rollback: 1 to 100 percent (default 50).

## What it does

1. A deploy succeeds (the normal health check already passed) and the watch starts. The version
   to go back to is fixed at that moment: the newest earlier digest that deployed successfully.
   With none, there is nothing to roll back to and the watch ends.
2. Every 15 seconds the panel reads the app's health probes since the deploy. The monitor takes
   one a minute for every app with a running container. With at least two failed probes, if
   the share of failed ones reaches the threshold, the rollback starts. A probe of a container
   that was replaced while it was being made does not count.
3. The last 200 lines of the bad container are saved on its deployment, with the app's
   environment values blanked, and shown on the app page to roles that may view logs. If they
   cannot be read in 20 seconds the rollback goes on without them.
4. The rollback is the normal rollback: a new deployment marked as a rollback, with the same
   per-app exclusion, the same pull, health check, proxy switch and stop of the bad container.
   It is audited as `deploy.auto_rollback` with the reason (`health`), the counts and both
   digests, and an alert mail is sent. A rollback is never watched itself.
5. The watch ends when the time is up (also if reads fail), when the app no longer runs the container
   this deploy started (someone deployed or rolled back meanwhile, even the same image), or after a
   rollback. The alert mail goes out once the rollback has succeeded; a failed rollback has its
   own failure mail.

## Limits

- The signal is the monitor's health probe of the app, not the share of 5xx answers: the proxy
  does not count answers per route yet.
- Setting changes apply from the next deploy. A watch survives a panel restart or update: it
  goes on with the time it has left. If that time ran out while the panel was down, the deploy
  stays as it is and the audit log says the watch was dropped.
- If another deploy holds the app when the rollback is due, the rollback is skipped and audited
  as denied.
- A rollback needs an earlier successful deployment and its image on the server.
