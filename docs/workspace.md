# Workspace file

A workspace file writes down the apps, domains, env variable names and health settings of a panel in
one JSON file. The panel reads it strictly, compares it with its own state, shows the **plan** and
only then applies it. Open **Apps**, then **Workspace file** (Owner and Administrator, the same
permission as creating an app).

## The file

```json
{
  "version": 1,
  "apps": [
    {
      "name": "web",
      "server": "prod-1",
      "image": "ghcr.io/acme/web",
      "port": 8080,
      "health": { "enabled": true, "path": "/healthz", "expect": "2xx", "timeout_secs": 60 },
      "env": ["DATABASE_URL", "SESSION_KEY"],
      "domains": ["app.example.com"]
    }
  ]
}
```

- Unknown fields are refused, so a typo or a pasted value cannot slip in as a field.
- `env` holds **names only**. A name with an `=` in it is refused. Values never appear in the file, the
  plan, the audit log or the page. Set them on the app page as always.
- `image` is a repository, with no digest. A deploy still needs a pinned digest.
- `server` is the name of a server already added to the panel.
- At most 1 MiB, 200 apps, 20 domains and 100 env names per app. Every problem is listed with its place,
  for example `apps[0].health.path`.

## Plan, then apply

1. **Show the plan** compares the file with the panel and writes nothing.
2. The plan lists the **changes** it would make and the **differences it will not touch**.
3. **Apply the plan** repeats the comparison and refuses (409) if the changes are no longer the ones that
   were shown, so a panel that moved in between is never changed blind.

What apply does: creates apps that do not exist (registered only, with a placeholder digest, nothing
is deployed or started), sets health settings that differ, and adds missing domains. Domains are added
unverified, as on the app page. One audit entry `workspace.apply` records the plan fingerprint, the created
names and the counts, never a value.

What it never does: deploy, delete, change an image, port or server of an existing app, set an env value,
or touch proxy settings. Those differences are listed as notes. Applying a plan twice is safe: the second
run finds nothing to do.

A hostname that belongs to another app is not planned: the plan lists it as a note. The same holds for a new app whose name is already the component name of another app in the default environment: it is not planned and the note names the app that holds it. A health change
is written only if the stored settings are still the ones the plan showed, so a change made meanwhile is
never overwritten. The plan is bound to the ids of the apps and servers it was made for, so one that was
replaced meanwhile makes the plan stale. All writes of one apply happen in a single transaction: if one
fails, none stays. Changes skipped at write time (a name or hostname taken meanwhile) are counted and shown
on the result page with a warning. A file that is refused is never shown again in the form, because it may
hold a pasted secret: paste it again after fixing it. Pasted files may be up to 1 MiB.

## Not included yet

- Deleting what the file leaves out (the plan only notes it).
- Env values and secrets (by design: use the app page or the API).
- Changing the image, port or server of an existing app, and pinning digests or deploying from the file.
- Fetching the file from a repository, and exporting the current panel as a file.
- Proxy mode, access control and rate limits per domain.