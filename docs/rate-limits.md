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
restart. A bucket that has refilled completely is forgotten at the next sweep (every 30
seconds), and one not used for an hour is dropped. The table holds at most 100000 buckets.
When it is full of active buckets, a new address is let through uncounted so that the
counted ones keep their state.

## Stored form

`routes.json` gets two optional keys per route, left out when unset so an unchanged route
keeps its bytes and checksum: `"rate":{"rps":5,"burst":20}` and `"block":["203.0.113.0/24"]`.
The columns are `domains.rate_rps`, `domains.rate_burst` and `domains.ip_block`
(migration 0034, metadata only; see the file for how to undo it).
