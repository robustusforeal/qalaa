# Deploy approval and freeze windows

Production changes should not depend on one person's click. For each app the Owner can require
a second user to approve a deploy before it starts, and can freeze deploys at set times.
Everything is off by default; an app without rules deploys as before.

## Where

App page, **Deploy rules**. Only the Owner changes them (an Administrator who could switch them
off could approve their own deploys). Everyone who can see the app sees whether approval is
required, and a pending request.

## Approval

- Turn on **A second user must approve every deploy** and set how many hours (1 to 168) a
  request waits.
- A deploy then does not start. It becomes one pending request per app (a second request shows
  the first) with the digest, who asked and when it expires.
- Another Owner or Administrator approves it: the deploy starts under the original request.
  **The person who started it cannot approve it.** Anyone with deploy rights, including the
  requester, may refuse it.
- The request keeps the idempotency key it came with, and the approved deploy starts under it, so
  retrying the same call with the same key neither asks again nor deploys twice, for as long as
  the request is pending or its deploy has started. Reuse the key of the original request (a
  call with no key gets a new one each time, and a call for the same digest that joins a waiting
  request does not replace that request's key, so its own key is not remembered). Once a request is refused or has expired, the same call
  makes a new request. While a request waits for one
  digest, a request for another digest is refused (`409 approval_pending`): decide the first one.
  A build that is not queued by a person has no requester, so any approver may approve it; a
  build queued by a person cannot be approved by that person.
- A request that is not decided in time expires and can no longer be approved. A deploy that is
  approved while another deploy of the app runs is refused as busy; the request is then used
  up, so ask again.
- The deploy button, the API and the automatic deploy after a build all go through the same
  rule. An API call answers `409 approval_required` and creates the request; a build is
  finished and shows its deploy as waiting for approval. If the rules cannot be read, nothing
  is approved or started.

## Freeze windows

- Choose the weekdays and a time range in UTC (`HH:MM`, and `24:00` as the end of the day).
  The window is the same range on each chosen day and never crosses midnight.
- During the window every deploy is refused (`409 deploys_frozen` for the API). The Owner can
  still deploy by ticking **Override the freeze window** on the deploy form, which appears only
  during a freeze and only for the Owner. Tokens cannot override.
- With both rules, the freeze comes first. An Owner's override is recorded on the request, so
  it can be approved during the window. A freeze that begins while a request waits holds it
  back, unless the request carried an override.

## Rollbacks

Rollbacks are never held back by either rule: they are how a bad release is undone.

## Audit

`deploy.policy_set`, `deploy.approval_request`, `deploy.approve`, `deploy.refuse`,
`deploy.refused` (a freeze, or the requester approving) and `deploy.freeze_override`, each with
the app and the digest. An approved deploy is then audited as `deploy.start` with the approval.
