# Pull request previews

A git app can deploy each pull request to its own address, for example
`pr-12.app.example.com`. The preview is built from the head commit of the pull request,
rebuilt when new commits arrive, and removed when the pull request is closed or merged.
It works with the same git hosts as builds: GitHub, Gitea (and Forgejo) and GitLab.

## Set it up

1. The app needs working build settings and a webhook, see [builds.md](builds.md).
2. In the git host, let the same webhook send **pull request** events (**merge request
   events** on GitLab) as well as pushes.
3. In the app, open **Pull request previews** and set:

   | Setting | Meaning |
   |---|---|
   | Deploy a preview for each pull request | Off by default. |
   | Base domain | A preview is served at `pr-<number>.<base domain>`. The result must be a valid domain name, checked like any other domain. |
   | Most previews at once | 1 to 10, default 3. |
   | Also deploy pull requests from forks | Off by default. |
   | Secrets a preview receives | The names of this app's secrets that a preview may have. Empty by default. |

4. Add a wildcard DNS record for the base domain (`*.app.example.com`) that points at the
   app's server. A preview host is checked against DNS like any domain: until it points at
   the server the preview runs but is not routed, and the check is repeated at the next push.

## What happens

- **Opened or reopened:** the panel creates a preview app named `<app>-pr-<number>`, with its
  own container and its own domain, and queues a build of the pull request head. The build
  uses the normal build queue and deploys when it passes, like a push to the app's branch.
  App names are limited to 40 characters, so a long app name leaves no room for the suffix
  and its previews are refused (`preview.refused`, reason `name_too_long`). A preview shows
  in the app list under that name.
- **New commits:** the preview is rebuilt at the new head commit.
- **Closed or merged:** the preview's container is removed, its route is dropped, and its
  app is deleted. This also works if previews were switched off in the meantime.
  A removal that cannot finish (a deploy of the preview is running, or the server cannot be
  reached) is retried every minute until it does. The previews page marks such a preview and
  has a **Remove preview** button.

A preview takes the build settings, the deploy key, the health check and the resource
limits of the app. Its build fetches the pull request head by the git host's ref
(`refs/pull/<n>/head`, or `refs/merge-requests/<n>/head` on GitLab) from the app's own
repository, so a fork's commits are built without cloning the fork.

## Secrets

A preview gets **only** the secrets named in the allow-list, with the values the app has
now. Nothing else is copied, and production secrets are never given to a preview by
default. A name the app does not have is ignored. The list is applied again on every
rebuild. Treat what you put on the list as visible to everyone who can open a pull request.

## Limits and refusals

- **Limit.** When the app already has the most previews it may have, a new pull request gets
  no preview. Nothing is stopped to make room. The refusal is recorded as `preview.refused`
  with the reason `limit`. A pull request that already has a preview can still be rebuilt.
- **Forks.** A pull request whose head repository differs from its target repository (or
  cannot be told from the payload) is refused unless **Also deploy pull requests from
  forks** is on, with the reason `fork`. A fork's code runs on your server with the secrets
  you named, so turn it on only for repositories you trust.
- Only deliveries that pass the webhook's credential check are read. The pull request
  number must be a positive integer, the head commit 40 hexadecimal characters and the
  branch a plain branch name; anything else is answered with 400.

An app that has previews cannot be deleted: a preview would keep running, with its copy of
the secrets. Delete the previews first, or close their pull requests.

## Audit

`preview.settings_set`, `preview.create`, `preview.redeploy`, `preview.remove` and
`preview.refused`, see [audit-actions.md](audit-actions.md). The rows hold the pull request
number, the host, the commit and the names of the secrets given, never values.

## Not done yet

- The panel does not post the address as a comment on the pull request: it has no outbound
  client or API token for the git hosts. This is a follow-up.
