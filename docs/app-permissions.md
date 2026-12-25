# Permissions per app

An Owner can limit a user to chosen apps. A user with no limit keeps today's behaviour:
the role (Owner, Admin, Viewer) alone decides what that user may do, on every app.

## Set a limit

Open **Users**, choose **Choose apps** next to the user, tick **Limit this user to the apps
below**, tick the apps and save. Untick the limit to lift it. Saving ends the user's sessions,
so the new limit applies at once, and is written to the audit log as `user.apps_change`
with the app ids. The Owner cannot be limited. A limit with no app ticked means no app at all.

The limit narrows the role, it never widens it: a limited Viewer still cannot deploy.

A refusal is written to the audit log: `authz.denied` with the path for the panel, `token.denied`
with `app:<id>` for the API (`reason` is `app_limit`), at most 10 rows per user in 15 minutes.

## What a limited user can reach

The rule is deny by default and lives in one place, `qalaa_core::auth::scope::check_path`,
which a gate in front of every panel route calls (`web/scope.rs`).

| Path | Limited user |
|------|--------------|
| `/apps/{id}` and everything below it (pages, actions, logs, the log socket, usage, builds, secrets, domains, deploys) | the chosen apps; any other app answers 404 as if it did not exist |
| `/apps`, `/search`, `/search.json`, `/monitoring/usage`, `/logs/search` | allowed, and filtered to the chosen apps |
| `/`, the front page | redirects to `/apps` |
| sign-out, second factor, own tokens, own sessions | allowed |
| everything else (servers, terminal, backups, databases, monitoring, activity, alerts, users, registries, status, new apps, templates, import) | 403 |

A page added later is closed to a limited user until it is named in `check_path`.

## API and tokens

A token takes the limit of the user who made it. It is read on every call, not copied, so
setting or lifting a limit applies to existing tokens at once. `GET /api/v1/apps` lists the
chosen apps only; reading, deploying or rolling back any other app answers `404 not_found`.
The command line client uses the same API, so it is limited the same way.

## Not in this version

Roles per app (view, deploy, manage on one app only) are not built: the user's one role
applies to every chosen app.
