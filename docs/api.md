# API

A small JSON API for CI/CD. It lets a pipeline list apps, deploy an image digest, roll back and
check the result. It uses the same permissions and the same deploy code as the panel.

## Tokens

Create a token in the panel under **API tokens** (Owner and Admin). Choose a name, a role and
an optional lifetime (30, 90 or 365 days).

- The token is shown **once**. Only its SHA-256 is stored, so it cannot be recovered. Create a new one if it is lost.
- A token starts with `qlk_`, so secret scanners can recognise it. Store it in your CI secret store.
- The role cannot be higher than your own (see [roles.md](roles.md)). At use time the token has the lower of its role and its owner's current role, so demoting a user demotes their tokens.
- A token has the app limit of its owner, read on every call (see [permissions per app](app-permissions.md)). The app list shows only the chosen apps, and any other app answers `404 not_found`.
- An Owner sees and revokes every token, an Admin only their own. A revoked or expired token stops working at once.
- A user can hold at most 50 active tokens.
- Changing your password, or a second-factor reset of your account, revokes all your tokens. Create new ones afterwards.

| Role | Can call |
| --- | --- |
| viewer | `GET` endpoints except logs |
| admin, owner | `GET` endpoints including logs, deploy, rollback |

## Requests

Send `Authorization: Bearer <token>`. Nothing else authenticates: session cookies are never read
by `/api/v1`, and a request that carries only a cookie is refused with `bearer_required`.
Bodies are JSON (`Content-Type: application/json`, at most 16 KiB). Unknown JSON fields are refused.

Failed authentication is limited per client address (20 failures in 15 minutes, then `429`).
Every deploy and rollback, and every refusal, is written to the audit log with the token as the actor.

## Errors

Every error has the same shape. `code` is stable, `message` is fixed text and never holds internal detail.

```json
{ "error": { "code": "forbidden", "message": "This token is not allowed to do this." } }
```

| Status | `code` |
| --- | --- |
| 400 | `invalid_request` |
| 401 | `unauthorized`, `bearer_required` |
| 403 | `forbidden` |
| 404 | `not_found`, `no_container` (logs of an app with no running container) |
| 405 | `method_not_allowed` |
| 409 | `deploy_in_progress`, `idempotency_key_reused`, `invalid_rollback_target`, `managed_database`, `stack_app` (databases and [stacks](stacks.md) are not deployed or rolled back here), `deploys_frozen`, `approval_required` (see [deploy-rules.md](deploy-rules.md)) |
| 413 | `payload_too_large` |
| 422 | `invalid_digest`, `invalid_idempotency_key` |
| 429 | `rate_limited` |
| 500 | `internal_error` |
| 502 | `logs_unavailable` (the server could not be read over SSH) |

## Endpoints

```sh
export QALAA=https://panel.example.com
export QALAA_TOKEN=qlk_...
```

### List apps

```sh
curl -sS -H "Authorization: Bearer $QALAA_TOKEN" $QALAA/api/v1/apps
```

```json
{ "apps": [ {
  "id": "0b0e...", "name": "web", "server": { "id": "7c1d...", "name": "s1" },
  "image": "ghcr.io/acme/web", "digest": "sha256:ab12...", "status": "succeeded"
} ] }
```

`status` is the state of the latest deployment: `none`, `pending`, `running`, `succeeded` or `failed`.

Add `?name=NAME` to find an app by its exact name (case sensitive, URL-encoded). The answer has
the same shape: a list with that one app, or an empty list when there is no such app. An app
outside the token's app limit gives the same empty list as an unknown name, so a limited token
cannot learn which names exist. Any value that is not an exact name, such as one with odd
characters, simply matches nothing. Other query parameters are ignored, as before.

```sh
curl -sS -H "Authorization: Bearer $QALAA_TOKEN" "$QALAA/api/v1/apps?name=web"
```

### One app

`GET /api/v1/apps/{id}` returns the same object plus `deployments`, the latest 10:

```sh
curl -sS -H "Authorization: Bearer $QALAA_TOKEN" $QALAA/api/v1/apps/$APP_ID
```

### Latest log lines

`GET /api/v1/apps/{id}/logs?tail=N` returns the last lines of the app's current container, the
same text as the log page and its download. Admin and Owner tokens only; a viewer token gets
`403 forbidden`. The app limit of the token applies (another app is `404 not_found`).

- `tail` is a whole number from 1 to 2000, default 200. Anything else (0, 2001, text, a
  negative number) is `400 invalid_request`.
- An app with no running container is `404 no_container`; a server that cannot be read is
  `502 logs_unavailable`.
- Every log read attempt that gets as far as the app's server is written to the audit log
  like a log download, with the token as the actor: as a success, or as a failure when the
  app has no running container or the read fails. A refused role is audited as a denial.
  Requests refused earlier (a bad `tail`, an app outside the token's limit, an unknown app)
  are not logged. The log text is never stored in the audit log.

```sh
curl -sS -H "Authorization: Bearer $QALAA_TOKEN" "$QALAA/api/v1/apps/$APP_ID/logs?tail=100"
```

```json
{ "app": "0b0e...", "tail": 100, "truncated": false,
  "lines": ["2026-12-17T10:00:00Z listening on :8080", "..."] }
```

`lines` holds one string per line, timestamps included. The text comes from the app, so treat
it as untrusted data: show it as text, never as markup. `truncated` is true when the server
cut the output at its size limit. Logs can contain secrets the app printed, so keep a CI job's
output private.

### Deploy

`POST /api/v1/apps/{id}/deploy` runs a digest of the app's image, exactly like the Deploy button.
Pass the digest your build pushed. Send an idempotency key (header or body field) so a retried
job does not deploy twice; without one a random key is used.

```sh
curl -sS -X POST $QALAA/api/v1/apps/$APP_ID/deploy \
  -H "Authorization: Bearer $QALAA_TOKEN" \
  -H "Idempotency-Key: $CI_PIPELINE_ID-deploy" \
  -H "Content-Type: application/json" \
  -d '{"digest":"sha256:<64 hex characters>"}'
```

`202` with `{ "deployment": { "id": "...", "replayed": false } }`. The same key and digest sent
again answers `200` with `"replayed": true` and the first deployment's id. Another deploy of the
app still running gives `409 deploy_in_progress`.

### Rollback

`POST /api/v1/apps/{id}/rollback` re-runs an earlier **successful** deployment of another digest.
Name the deployment, not a digest.

```sh
curl -sS -X POST $QALAA/api/v1/apps/$APP_ID/rollback \
  -H "Authorization: Bearer $QALAA_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"deployment":"<deployment id>"}'
```

### Deployment status

`GET /api/v1/apps/{id}/deployments/{deployment}` (the app's latest 100 deployments).

```sh
curl -sS -H "Authorization: Bearer $QALAA_TOKEN" $QALAA/api/v1/apps/$APP_ID/deployments/$DEP_ID
```

```json
{ "deployment": { "id": "...", "status": "succeeded", "digest": "sha256:...",
  "error_code": null, "rollback_of": null, "created_at": "2026-12-12 10:00:00" } }
```

Poll until `status` is `succeeded` or `failed`. `error_code` names the failure.

### Why a deployment failed

`GET /api/v1/apps/{id}/deployments/{deployment}/log` (Admin and Owner tokens; each read is in
the audit log as `logs.download`). The text is redacted like the panel's logs and limited to
the last 2000 lines.

```json
{ "deployment": "...", "error": "...", "truncated": false, "lines": ["..."] }
```

## Metrics for Prometheus

`GET /metrics` returns the latest monitoring samples in the Prometheus text format. It is outside the panel's session and CSRF layers and uses the same rule as `/api/v1`: only `Authorization: Bearer <token>` is accepted. A request with a cookie and no token gets 401 `bearer_required`, a request with no credential gets 401, and a token limited to some apps gets 403 (the page names every server and app). The role must be allowed to view monitoring. It is served by the panel's own listener; there is no second port.

One gauge per stored metric, named `qalaa_<metric>` (for example `qalaa_cpu_pct`), (`cpu_pct`, `mem_pct`, `disk_pct`, `inode_pct`, `load_per_core`, `container_cpu_pct`, `container_mem_pct`, `container_running`, `container_restart_count`, `container_oom`, `app_health_ok`, `server_up`, `tls_days_left`, `job_ok`, `security_ok`; see [monitoring.md](monitoring.md)), taken from the newest sample of each target when that sample is under three minutes old. Labels are `server`, `app`, `container` and `mount`, filled with the names the panel shows. No host address, URL, environment value, domain, job name or message text is ever a label. Several certificates of one server, or several jobs of one app, are folded into one series with the worst value. Not exposed: `load1`, and `container_restarts_10m`, which is derived only for alert rules (use `increase` on `qalaa_container_restart_count`). Also exposed:

| Name | Meaning |
|---|---|
| `qalaa_deployments{status}` | Deployments on record, by status |
| `qalaa_alert_deliveries{channel,result}` | A gauge, not a counter: retained alert deliveries (a resend or history cleanup can lower it) by channel (`email`, the channel kinds, `outgoing`) and result (`ok`, `failed`) |
| `qalaa_last_successful_backup_age_seconds` | Seconds since the last successful backup finished; absent when there is none |
| `qalaa_monitor_last_round_age_seconds` | Seconds since the monitor last finished reading a server. Alert on it from outside the panel: a stopped monitor sends nothing itself |

Create a token for a user with the Owner or Admin role (or Viewer, who may view monitoring) without an app limit, put it in a file readable only by Prometheus, and add:

```yaml
scrape_configs:
  - job_name: qalaa
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/qalaa-token
    static_configs:
      - targets: ["panel.example.com"]
```
## CI examples

The deploy action in `.github/actions/deploy` does these steps for GitHub Actions: it checks its inputs, sends one deploy request with an idempotency key, then polls the deployment until it ends. The shell script below does the same for any other CI system, for example GitLab CI. The action's inputs are in [its README](../.github/actions/deploy/README.md).

### Statuses and exit codes

A deployment has the status `pending`, `running`, `succeeded` or `failed`. Poll until it is `succeeded` or `failed`. Any other value is an error.

The script uses these exit codes. They belong to the script, not to the API.

| Exit code | Meaning |
| --- | --- |
| 0 | The deployment succeeded. |
| 1 | The deployment failed. See the app page in the panel. |
| 2 | An input is missing or wrong, or the API answered with an error or an unknown status. |
| 3 | The wait ran out before the deployment ended. The deployment may still finish. |

### A shell script

Save it as `qalaa-deploy.sh`. It needs `curl` and `jq`. The token comes from the environment, is never printed, and is passed to `curl` through its standard input, so it does not appear in the process list. Do not run it with `sh -x`.

```sh
#!/bin/sh
# Usage: QALAA_URL=... QALAA_TOKEN=... QALAA_APP=<app id> QALAA_DIGEST=sha256:... sh qalaa-deploy.sh
set -eu

: "${QALAA_URL:?set QALAA_URL}" "${QALAA_TOKEN:?set QALAA_TOKEN}"
: "${QALAA_APP:?set QALAA_APP}" "${QALAA_DIGEST:?set QALAA_DIGEST}"
TIMEOUT="${QALAA_TIMEOUT:-600}"
# In GitLab: one key per job, so a repeated request does not deploy twice. Elsewhere every run
# gets its own key; set QALAA_KEY to the same value to make a retry replay the first run.
KEY="${QALAA_KEY:-qalaa-${CI_PIPELINE_ID:-manual-$(date +%s)}-${CI_JOB_ID:-$$}}"

case "$QALAA_DIGEST" in
  sha256:????????????????????????????????????????????????????????????????) ;;
  *) echo "digest must be sha256:<64 hex characters>" >&2; exit 2 ;;
esac

# The token goes in through stdin, never through an argument.
api() {
  printf 'header = "Authorization: Bearer %s"\n' "$QALAA_TOKEN" |
    curl --silent --show-error --fail --max-time 15 --config - "$@"
}

BASE="$QALAA_URL/api/v1/apps/$QALAA_APP"
START=$(date +%s)

dep=$(api -X POST "$BASE/deploy" \
  -H "Idempotency-Key: $KEY" -H "Content-Type: application/json" \
  -d "{\"digest\":\"$QALAA_DIGEST\"}" | jq -er .deployment.id) || {
  echo "deploy request failed" >&2; exit 2; }

while :; do
  status=$(api "$BASE/deployments/$dep" | jq -er .deployment.status) || {
    echo "status request failed" >&2; exit 2; }
  case "$status" in
    succeeded) echo "deployment $dep succeeded"; exit 0 ;;
    failed) echo "deployment $dep failed; see the Qalaa panel" >&2; exit 1 ;;
    pending|running) ;;
    *) echo "unknown deployment status" >&2; exit 2 ;;
  esac
  if [ $(( $(date +%s) - START )) -ge "$TIMEOUT" ]; then
    echo "timed out waiting for deployment $dep" >&2; exit 3
  fi
  sleep 3
done
```

Notes:

- `curl --fail` turns an HTTP error into a failure of the command, so the script stops on `4xx` and `5xx`. The error body is not printed, because it could echo input.
- The same idempotency key and digest sent again answer `200` with `"replayed": true` and the first deployment's id. A retried job therefore waits for the same deployment.
- The script does not follow redirects. Use the HTTPS address of the panel.

### GitLab CI

Create a masked variable `QALAA_TOKEN` in **Settings, CI/CD, Variables** and tick **Mask variable**. A masked variable is hidden in job logs. Tick **Protect variable** as well when only protected branches may deploy. Do not write the token in `.gitlab-ci.yml`.

```yaml
deploy:
  stage: deploy
  image: alpine:3
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  variables:
    QALAA_URL: https://panel.example.com
    QALAA_APP: 0b0e0000-0000-0000-0000-000000000000
    QALAA_DIGEST: $IMAGE_DIGEST   # set by the build job, sha256:...
  before_script:
    - apk add --no-cache curl jq
  script:
    - sh qalaa-deploy.sh
```

Replace the app id and the address with your own. The job fails when the script exits with a code other than 0.

### GitHub Actions

Use the deploy action. Store the token as an encrypted secret, never as plain text in the workflow.

```yaml
- uses: robustusforeal/qalaa/.github/actions/deploy@main
  with:
    url: https://panel.example.com
    token: ${{ secrets.QALAA_TOKEN }}
    app: 0b0e0000-0000-0000-0000-000000000000
    digest: ${{ steps.build.outputs.digest }}
    timeout: '600'
```

The action masks the token before it reads anything else. It fails the step when the deployment fails or the timeout (1 to 3600 seconds) is reached.