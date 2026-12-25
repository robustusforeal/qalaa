# Built-in build, registry and gated promote

Phase 2a. A push to git builds an image on a builder server, checks it, and only then
promotes it. Nothing is promoted or deployed if any step fails.

If another deploy, a restart or a recovery holds the app when the build passes, the
auto-deploy waits for it for up to 30 minutes, and newer builds of the app wait behind it. If
the app is still busy then, the deploy is dropped and the failed deploy alert is sent. A
panel restart during the wait also ends it.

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
   | Install, build and start commands | Optional. Used only when the repository has no Dockerfile. See [Building without a Dockerfile](#building-without-a-dockerfile). |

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

## Building without a Dockerfile

A repository that has a Dockerfile keeps using it, exactly as described above. When the
Dockerfile that the build would use (the *Dockerfile path*, or `Dockerfile` or `dockerfile`
in the *Build folder*) is missing, which includes a configured path that does not exist, Qalaa looks at the build folder instead, detects the language and makes
a Dockerfile itself. The image then goes through the same build, push, check, migration
dry-run and promote steps as any other.

| Found in the build folder | Language | Base image | Install | Build | Start |
|---------------------------|----------|------------|---------|-------|-------|
| `package.json` | Node.js | `node:<major>-slim`, the major from `engines.node` (16 to 24), else 22 | `npm ci` with `package-lock.json`, `corepack enable && pnpm install --frozen-lockfile` with `pnpm-lock.yaml`, `corepack enable && yarn install` with `yarn.lock`, else `npm install` | `run build` when the `build` script exists | `start` script, else `node <main>`, else `node index.js`, `server.js` or `app.js` |
| `go.mod` | Go | `golang:<major.minor>-alpine` (from the `go` line, 1.18 to 1.26, else 1.23), copied into `alpine:3.20` | `go mod download` | `go build -o /out/app .` | `/app/app` |
| `composer.json` | PHP | `php:<major.minor>-cli` (from `require.php`, else 8.3) | `composer install --no-dev ...` | none | PHP's built-in web server on `public/` if `public/index.php` exists, else the folder |
| `requirements.txt` or `pyproject.toml` | Python | `python:3.12-slim` | `pip install -r requirements.txt`, or `pip install .` | none | Django, FastAPI, Flask or `main.py`/`app.py`, see the plan |
| `index.html` (or `public/index.html`) | Static site | `nginxinc/nginx-unprivileged:1.27-alpine` | none | none | nginx |

The first match in this order wins: Node.js, Go, PHP, Python, static site. The framework
(Next.js, Express, Django, Laravel and others) is read from the dependency files and is
shown in the plan; it only changes the default start command.

**The plan.** The app's *Builds* page has a *Build plan* section with two columns: what was
detected, and what the next build will use. *Detect now* clones the branch on the builder
(shallow, nothing is built or pushed) and saves the result, so the plan can be read before
the first build. Every build without a Dockerfile detects again and saves the result for the
app, so the page always shows the last one. The build log starts its build step with a
*build plan* section that names the language, version, every command and which of them the
app settings overrode, or says that the repository's Dockerfile was used.

The page says whether the saved plan comes from a preview or a build, and for which commit. A
result never replaces the plan of a look that started later, or of other source settings. Each
builder runs one preview at a time; a second *Detect now* is refused until it finishes.

**Overriding.** The build settings have an install, a build and a start command. An empty
field keeps the detected command, and the detected one is shown in the field as a hint. Write
`true` in the install or build field to skip that step. The overrides are saved per app and
audited with the build settings (`build.config`, which records which of the three are set).
A static site has no commands, so overrides do nothing there. A Go build must write its
binary to `/out/app`, because that is the file the final image runs.

**What the generated Dockerfile does.**

- Official base images with a pinned version, no `latest`.
- The app runs as a non-root user: `node`, `www-data`, or a new `app` user (Python, Go),
  and `nginx` for the static image. The install and build steps run as root, so an app
  cannot write to its own folder at run time. Write to a volume instead.
- `PORT` is set (3000 for Node.js, 8000 for Python, 8080 for the others), but a command you
  write yourself, or a `start` script of the repository, does not have to use it. Make the
  app listen on the configured port, and set the app's internal port in Qalaa to the same
  number.
- `.git` is excluded from the image: the files are copied through a first build stage that
  deletes it, so it is in no layer. The copied files are made readable for the non-root
  user. Other files in the build folder are copied, so a `.env` file in the repository ends
  up in the image, as it would with a hand-written Dockerfile. A static site publishes every
  file of its folder.
- Each command is written as a JSON string in the exec form (`RUN ["sh","-c","..."]`).
  A quote or backslash in a command is escaped and a line break is refused, so a command
  can never add a Dockerfile instruction of its own.

**Limits.** Detection reads only the build folder, two levels deep, and the files named in
the table (at most 64 KiB each). It does not read monorepo workspaces, does not guess
databases or other services, and does not run the repository's code. The Django, Flask and
PHP defaults use development-grade servers: set a start command with Gunicorn, or a
production server of your choice, for real traffic. If nothing is detected, or a start
command cannot be found, the build stops before building with the code `plan_failed`, and
the log says what to add.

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
- Pull request and merge request events are handled by the same endpoint after the same
  credential check; see [previews.md](previews.md).
- A newer push skips the webhook builds of the app still waiting in the queue; each shows
  "Skipped" with that reason and is audited (`build.supersede`). Builds started by hand stay.
  A queued build can also be cancelled on the Builds page (`build.cancel`). A running build
  cannot be cancelled.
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
