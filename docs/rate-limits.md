# Rate limits and blocked addresses

Each domain can limit how fast one client address may send requests, and can refuse
chosen addresses. Both are enforced by the Qalaa proxy on the HTTPS listener.

## Settings

Open the app page, find the domain in the Domains table and expand "Rate limit and
blocked addresses". The Owner and Admin roles can change it; a Viewer only sees a summary.

| Field | Meaning |
| --- | --- |
| Requests per second | Tokens added to a client's bucket every second. 1 to 10000. Empty means no limit. |
| Burst size | Size of the bucket, so a client may send this many requests at once. 1 to 100000. Empty means the same as the rate. |
| Blocked addresses | One address or CIDR range per line (IPv4 or IPv6, up to 100 entries). |

A bad value refuses the whole form and nothing is stored. Every change is written to the
audit log (`domain.limits_set`) and the new route file is applied to the server at once.
The proxy reloads it without dropping connections, and a changed limit applies to the next
request.

## What the client sees

| Case | Answer |
| --- | --- |
| Address is in the blocked list | `403` |
| Address is outside the allowed list (existing access rule) | `403` |
| Maintenance mode is on | `503` with `Retry-After` |
| Over the rate | `429` with `Retry-After` (seconds until a token is free, at least 1) |

The checks run in that order, and a refused request costs no token. The rate limit is
charged before the password check of a domain with basic auth, so a flood costs no
password hashing either.

## Which address is used

The address of the TCP peer, always. `X-Forwarded-For` and similar headers are never read,
because a client can write them. Qalaa has no trusted upstream proxy setting, so a domain
that sits behind another proxy sees that proxy's address for every client: block and limit
at the first hop instead. An IPv6 client shares one bucket with its whole /64 network.

## Memory

Buckets live in the proxy's memory, one per domain and client address, and are lost on a
restart. A bucket is dropped at the next sweep (every 30 seconds) only after it has been unused for 100000 seconds, the longest any allowed limit needs to refill, so dropping one never gives a client more requests than it would have regained.
The table holds at most 100000 buckets. When it is full, a new address replaces the least
recently used of a small sample, so the limit keeps counting during a flood of addresses.

## Upgrading

Update the proxy on a server before saving rate limits or blocked addresses for its
domains. An older proxy does not know the two new keys, refuses the route file and keeps
serving its previous routes; the proxy block of the app page then shows a version mismatch
between "applied" and "running". The generated route file is also limited to 1 MiB, the
proxy's own limit: a configuration that would exceed it is refused with an error instead of
being written.

## Stored form

`routes.json` gets two optional keys per route, left out when unset so an unchanged route
keeps its bytes and checksum: `"rate":{"rps":5,"burst":20}` and `"block":["203.0.113.0/24"]`.
The columns are `domains.rate_rps`, `domains.rate_burst` and `domains.ip_block`
(migration 0034, metadata only; see the file for how to undo it).

## Redirect and HSTS per domain

Each domain row on the app page has a *Redirect and HSTS* form (the same roles that manage
the app).

- **Redirect.** Pick another verified domain of the same app and this host answers `301` to
  it on both HTTP and HTTPS, with the same path and query. Nothing is served from the
  redirecting host, so its other rules do not apply. A target must not redirect itself and a
  domain that other domains redirect to cannot redirect: loops and chains are refused. The
  redirecting host still gets its own certificate, so HTTPS requests to it are answered.
  Removing the target clears the redirect. The choice is audited as `domain.edge_set`.
- **HSTS.** Choose 5 minutes, 1 day, 30 days or 1 year and HTTPS responses from the app get
  `Strict-Transport-Security: max-age=N`. A header the app sends itself is never replaced,
  and the HTTP redirect never carries it. **HSTS is hard to undo:** browsers keep the rule
  for the whole max age, and the domain must keep serving valid HTTPS until it ends. Start
  with a short age. There is no `includeSubDomains` or `preload`.

`routes.json` gets `"hsts":86400` and `"redirect":"example.com"` per route, left out when
unset. The columns are `domains.hsts_max_age` and `domains.redirect_to` (migration 0039,
metadata only; see the file for how to undo it). As with rate limits, update the proxy before
saving either setting: an older proxy refuses the route file and keeps its previous routes.
