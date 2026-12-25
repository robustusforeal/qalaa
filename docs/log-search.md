# Search logs across apps

**Search logs** (sidebar, Observe) finds a text in the recent logs of several apps at once.
It is for Owners and Admins, like the per-app logs, because logs can hold secrets the app
printed.

## How it works

Nothing is collected or stored. Each search reads the newest lines of the running container
of every app you may see, over SSH, and matches your text in the panel.

- **Text**: up to 100 characters, case and Arabic vowel marks ignored. The text is only
  something to look for. It never reaches a shell: the remote command holds only numbers and
  a validated, quoted container name.
- **App, server, time range**: optional filters. The time range is 15 minutes, 1 hour, 6
  hours or 24 hours, and never more than a day.
- **Who sees what**: only apps inside your limit (see [permissions per app](app-permissions.md)).
  Databases are not searched.

## Bounds

| What | Limit |
|------|-------|
| lines read per app | 2000 (the newest within the time range) |
| apps searched at once | 20 |
| lines shown | 200, newest first |
| searches running at once, over all users | 2 (the next gets 429) |
| whole search | 45 seconds |

A search is cancellable: the reads run as tasks tied to the request, so closing the tab or
reaching the 45 second limit aborts every SSH read. Apps that did not answer are counted on
the page, never hidden. Apps whose read filled the line limit, or the 1 MiB read limit, are counted
too, since a match may be among the older lines.

## Audit

Each search writes `logs.search` with the number of apps, the time range, the length of the
text and the number of matches. The text itself is not written.

## Not in this version

Collecting logs into the panel, a retention setting, masking of marked secrets in stored logs,
and saving a search as an alert are not built: nothing is stored, so there is nothing to
retain or mask yet.
