# API

A small JSON API for CI/CD. It lets a pipeline list apps, deploy an image digest, roll back and
check the result. It uses the same permissions and the same deploy code as the panel.

## Tokens

Create a token in the panel under **API tokens** (Owner and Admin). Choose a name, a role and
an optional lifetime (30, 90 or 365 days).

- The token is shown **once**. Only its SHA-256 is stored, so it cannot be recovered. Create a new one if it is lost.
- A token starts with `qlk_`, so secret scanners can recognise it. Store it in your CI secret store.
- The role cannot be higher than your own. At use time the token has the lower of its role and its owner's current role, so demoting a user demotes their tokens.
- A token has the app limit of its owner, read on every call (see [permissions per app](app-permissions.md)). The app list shows only the chosen apps, and any other app answers `404 not_found`.
- An Owner sees and revokes every token, an Admin only their own. A revoked or expired token stops working at once.
- A user can hold at most 50 active tokens.

| Role | Can call |
| --- | --- |
| viewer | `GET` endpoints |
| admin, owner | `GET` endpoints, deploy, rollback |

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
| 404 | `not_found` |
| 405 | `method_not_allowed` |
| 409 | `deploy_in_progress`, `idempotency_key_reused`, `invalid_rollback_target`, `deploys_frozen`, `approval_required` (see [deploy-rules.md](deploy-rules.md)) |
| 413 | `payload_too_large` |
| 422 | `invalid_digest`, `invalid_idempotency_key` |
| 429 | `rate_limited` |
| 500 | `internal_error` |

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

### One app

`GET /api/v1/apps/{id}` returns the same object plus `deployments`, the latest 10:

```sh
curl -sS -H "Authorization: Bearer $QALAA_TOKEN" $QALAA/api/v1/apps/$APP_ID
```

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

Poll until `status` is `succeeded` or `failed`. `error_code` names the failure; the panel shows the detail.

### Wait for a deploy in CI

```sh
dep=$(curl -sSf -X POST ... | jq -r .deployment.id)
while :; do
  s=$(curl -sSf -H "Authorization: Bearer $QALAA_TOKEN" \
    $QALAA/api/v1/apps/$APP_ID/deployments/$dep | jq -r .deployment.status)
  case $s in succeeded) exit 0 ;; failed) exit 1 ;; esac
  sleep 3
done
```
