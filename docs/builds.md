# Built-in build, registry and gated promote

Phase 2a. A push to git builds an image on a builder server, checks it, and only then
promotes it. Nothing is promoted or deployed if any step fails.

```
git push -> POST /hooks/git/<app>   (HMAC-SHA256, replay-safe, rate limited)
         -> row in `builds` (queued)
         -> builder server over SSH: fetch the exact commit, docker build, push repo:<sha>
         -> check steps, run inside the pushed image (each with a time limit)
         -> optional migration dry-run on a throwaway database
         -> promote: latest and production point at the same digest, no rebuild
         -> optional auto-deploy of that digest through the normal deploy flow
```

## Set-up

1. **Builder server.** Add the server as usual, then press *Make this a builder* on the
   Servers page. The builder needs Docker with the `buildx` plugin, `git`, `ssh` and
   coreutils `timeout`. Add the git host's key to the SSH user's `~/.ssh/known_hosts` once
   (for example `ssh-keyscan github.com >> ~/.ssh/known_hosts`). Qalaa checks the host key
   of the git server and never trusts it on first use.
2. **Registry.** Open *Image registries*. Add the registry host and a user and password or
   token. The password is sealed with the panel key and is never shown again. An app's
   image repository must be `<registry host>/<name>`, for example `ghcr.io/acme/web`; the
   build pushes to `<image repository>:<commit sha>` and logs in with the credentials saved
   for the host. The servers that run the app must be able to pull from that registry
   (log them in once with `docker login`, or use a registry that needs no login).
3. **App build settings.** Open the app, then *Builds*:

   | Setting | Meaning |
   |---------|---------|
   | Repository | `https://host/path`, `ssh://git@host/path` or `git@host:path`. No password in the address. A private repository needs an SSH address and a deploy key. |
   | Branch | Only pushes to this branch build. Other branches, tags and branch deletions are ignored. |
   | Builder server | A server marked as a builder. |
   | Webhook secret | Shared with the git host. 16 to 256 characters. Write-only. |
   | Deploy key | An OpenSSH private key, written to the builder's tmpfs with mode 600 for one build and removed. Write-only. |
   | Check steps | One command per line, at most 10. Each runs inside the built image with no network, no capabilities and no environment (the app's secrets are not given to a check). The image needs a `sh`. |
   | Time limit | Seconds for each check step and for the migration dry-run (10 to 3600). |
   | Migration command | Optional. See below. |
   | Auto-deploy | Deploy the promoted digest when every step passed. |
   | Build folder | Optional. A folder inside the repository used as the build context. Empty means the repository root. |
   | Dockerfile path | Optional. A file inside the repository, given from the repository root (not from the build folder). Empty means `Dockerfile` in the build folder. |
   | Fetch submodules | Off by default. See below. |

   Both paths must be relative: no `..`, no leading `/` or `-`, no `//`, only letters,
   digits and `. _ / ~ + -`, at most 200 characters. A path that is refused is shown with an
   error and nothing is saved. Before the build the builder also resolves symbolic links and
   stops when either path leads outside the repository. With nothing set the build runs
   `docker build .` at the repository root as before.
4. **Webhook.** In the git host, add a webhook: payload URL
   `https://<panel>/hooks/git/<app name>`, content type `application/json`, the secret from
   step 3, and the *push* event only. A GitHub `ping` is answered with 200 once the signature
   is valid. Payloads above 2 MiB are refused. The host is recognised from the request, so
   the same URL works for all three:

   | Host | Settings | What Qalaa checks |
   |------|----------|-------------------|
   | GitHub | Content type `application/json`, the secret, event *Just the push event*. | `X-Hub-Signature-256: sha256=<hex>`, the HMAC-SHA256 of the body. Event `X-GitHub-Event`, delivery `X-GitHub-Delivery`. |
   | Gitea, Forgejo | Target URL as above, HTTP method POST, content type `application/json`, the secret, trigger *Push events*. | `X-Gitea-Signature: <hex>`, the HMAC-SHA256 of the body with no prefix. Event `X-Gitea-Event: push`, delivery `X-Gitea-Delivery`. |
   | GitLab | *Settings > Webhooks*, the URL, *Secret token* set to the secret, trigger *Push events*. | `X-Gitlab-Token`, which must equal the secret. Event `X-Gitlab-Event: Push Hook`, delivery `X-Gitlab-Event-UUID` (or `Idempotency-Key`). |

   All three send a JSON body with `ref` (for example `refs/heads/main`) and `after` (the new
   commit id). Qalaa reads only those two fields, and a deleted branch (an all-zero `after`)
   builds nothing. GitLab's token is not bound to the body, so use HTTPS for the hook URL.

## What the webhook does and refuses

- The credential is checked in constant time before anything else. The host is the first
  one of these headers that is present: `X-Hub-Signature-256` (GitHub), `X-Gitea-Signature`
  (Gitea), `X-Gitlab-Token` (GitLab). Only that header is judged, so a request that carries
  several is never accepted because a later one is valid. A bad or missing credential is
  answered with 401 and audited; failures are limited to 10 per address per 15 minutes.
- A repeated delivery id (`X-GitHub-Delivery`, `X-Gitea-Delivery` or `X-Gitlab-Event-UUID`)
  for the same app queues nothing (the database enforces it).
- At most 5 builds may wait for one app. More are refused with 429.
- Only one build per app runs at a time (a partial unique index). Builds of different apps
  run side by side, up to `QALAA_BUILD_CONCURRENCY`.
- The queue is the `builds` table, so queued builds survive a restart. A build that was
  running when the panel stopped is marked failed (`interrupted`).

## Migration dry-run

If a migration command is set, it runs after the checks and before the promote:

1. A throwaway Postgres container starts on a new Docker network created with `--internal`
   (no route out, no published port, no password).
2. If `~/.qalaa/dumps/<app>/latest.dump` (a `pg_dump -Fc` file) or `latest.sql` exists on
   the builder, it is restored first. Otherwise the database starts empty.
3. The command runs inside the built image with `DATABASE_URL` pointing at the throwaway
   database.
4. Everything is removed afterwards, also on failure.

The result (`skipped`, `passed on an empty database`, `passed on a restored copy`, `failed`)
is recorded on the build. A failure blocks the promote. The live database is never contacted.
The dry-run does not show how long the migration takes on a large production database, and
an empty database proves less than a restored one.

## Promote

`docker buildx imagetools create` copies the pushed manifest to `latest` and `production`
in the registry. Nothing is rebuilt. Qalaa then reads both tags back and fails if either
does not show the pushed digest.

## Running your own registry

Any registry works. The plain `registry:2` image is enough:

```bash
docker run -d --name registry --restart unless-stopped \
  -p 127.0.0.1:5000:5000 -v registry-data:/var/lib/registry registry:2
```

Docker allows plain HTTP only for `localhost`. For a registry on another host put TLS in
front of it (a domain through the Qalaa proxy works) and turn on authentication, for
example htpasswd, then add the address and login on the *Image registries* page.

## Environment

| Variable | Meaning |
|----------|---------|
| `QALAA_BUILD_CONCURRENCY` | Builds that may run at once across apps, 1 to 8. Default 2. |

## Limits and risks, stated plainly

- The builder runs `docker build` on code from your repository. Treat that code as trusted:
  a build can use the builder's Docker. Use a dedicated builder server for untrusted code.
- A manual build needs a full commit id (the field starts with the last one). A push builds
  the new commit by itself.
- Submodules (opt in, one level deep): after the exact commit is checked out, the builder
  runs `git submodule update --init` with the same deploy key and checks again that the
  commit did not change. Every address in `.gitmodules` must be `https://host/path`,
  `ssh://user@host/path` or `user@host:path` with no password in it and no `..`; anything
  else (`file:`, `ext::`, `git:`, `http:`, a relative address) stops the build with exit
  status 15 before anything is fetched, and only the `https` and `ssh` transports are allowed.
  Submodules of submodules are not fetched. An `https` submodule must be public; an `ssh` one
  needs the same deploy key to have access and its host key in the builder's `known_hosts`.
- A build log keeps the newest 64 KiB. Known secret values are blanked from it.
