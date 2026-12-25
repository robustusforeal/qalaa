# Outgoing webhooks

Other systems can react to what happens in the panel. The Owner adds an address and picks the
events it wants; every time one happens, the panel posts a small signed JSON message to that
address. This is separate from the alert webhook (one address for alerts only, see
[monitoring.md](monitoring.md)), but it checks addresses and signs messages the same way.

## What it does

**Webhooks** in the sidebar (Owner only). Up to 10 webhooks, each with:

- an `https` address that resolves only to public addresses;
- one or more events;
- a signing secret of its own, created by the panel, shown once when the webhook is added and
  kept sealed afterwards.

| Event | Sent when |
|---|---|
| `deploy.started` | A deployment is accepted and begins |
| `deploy.finished` | A deployment succeeded |
| `deploy.failed` | A deployment of an app or a stack failed |
| `build.failed` | A build failed, or its automatic deploy could not start |
| `deploy.auto_rollback` | An automatic rollback started |
| `backup.failed` | A backup run failed |
| `monitor.down` | A server is unreachable or an app's health check fails (the alert fires) |
| `monitor.up` | The same alert resolves |

Rollbacks, drills and every other audited action send nothing.

## What the receiver gets

A `POST` with `Content-Type: application/json` and these headers:

| Header | Value |
|---|---|
| `X-Qalaa-Event` | The event name |
| `X-Qalaa-Delivery` | The delivery id (a UUID). Repeats and "send again" keep the same id |
| `X-Qalaa-Timestamp` | Unix seconds when this attempt was made |
| `X-Qalaa-Signature` | `sha256=` and the hex HMAC-SHA256 of `<timestamp>.<raw body>`, keyed with the secret |

```json
{
  "event": "deploy.failed",
  "delivery": "5b0f0f9e-0f55-4a52-a2b5-8d6a6c6f3d11",
  "at": 1800000000,
  "resource": "app:0b0a0a0a-0000-4000-8000-00000000000a",
  "outcome": "failure",
  "data": { "deployment": "...", "digest": "sha256:...", "code": "health_check" }
}
```

`resource` names what the event is about (`app:<id>`, `server:<id>`, ...). `data` holds the
same facts the audit log keeps for the event and never a secret.

To verify: recompute the signature over `<X-Qalaa-Timestamp>.<raw body>` with your secret,
compare in constant time, and refuse a timestamp that is too old. To drop repeats, remember
`X-Qalaa-Delivery`: the panel retries on failure, so a receiver that was slow can see one
delivery twice.

## Testing and editing

**Send a test** posts one delivery with the event `webhook.test`, signed like any other, and it
shows in the history. **Edit** changes the events and, if you type one, the address. The secret
and the history are kept. Deliveries already finished keep showing the address they went to; one
still waiting for a retry goes to the new address.

## Delivery

Nothing waits for the receiver. The event is queued from its own task, so a slow or dead
address never delays a deploy, a backup or a page.

- Each message is one delivery row with its own id.
- **Attempts:** the first one, then two retries after 30 seconds and after 5 minutes. A try
  that gets no answer, `408`, `425`, `429` or a `5xx` is retried; any other answer is final,
  because the receiver refused this message and sending it again will not change that.
- Each try has a 10 second limit for everything, the address lookup included. It follows no redirects and uses no proxy. The address is checked
  again before every try, so a name that starts to resolve to a private address stops being
  called.
- Removing a webhook ends its pending retries: the address and secret are read again before each retry.
- **History:** the page lists the last 50 deliveries with time, address (host only, never the
  path), event, status, number of tries and the last HTTP answer. A failed delivery has
  **Send again**, which posts the same body with the same delivery id.
- A delivery that failed for good is written to the audit log (`webhook.delivery_failed`).
  Adding, removing and sending again are audited too (`webhook.add`, `webhook.delete`,
  `webhook.resend`, `webhook.update`, `webhook.test`). The audit rows hold the event names, never the address or the secret.
- A delivery left "sending" by a restart is picked up when the panel starts, with the tries it
  has left and the same delivery id. One older than a day is marked failed instead.
- History is kept 30 days, with the hourly metrics. Removing a webhook removes its history.

## What it does not do

- Plain `http` addresses, and private or loopback addresses, are refused. There is no setting to
  allow them: the panel is the one that connects, so this stays a hard rule.
- No pausing a webhook: remove it and add it again.
- No per-app filter: an event is sent for every app and server.
- A receiver can get one delivery twice if the panel stops between its answer and the record of
  it: deduplicate on `X-Qalaa-Delivery`.
