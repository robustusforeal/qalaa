# Zero-downtime deploys

Order for every deploy and rollback: pull the digest, start the new container next to
the old one (unique name per deployment), probe `health_path` over HTTP until it answers,
write the proxy routes and read them back, wait the drain time, stop and remove the old
container.

Guarantees:

- A new container that exits or never answers its health path is removed after its logs
  are saved. The old one is never touched.
- If the route file cannot be written or verified, or the step times out, the routes are
  restored to the old container and the new one is removed.
- The old container keeps running for a 10 second drain after the switch. The proxy
  polls the route file every 2 seconds, so this covers the pickup delay and requests
  already in flight.

Limits:

- One instance per app. There is no multi-replica or blue/green setup.
- Connections held longer than the drain (websockets, streams, long downloads) are cut
  when the old container stops.
- Database migrations are not covered. During the drain both versions run against the
  same database, so migrations must work with the old and the new code.
- Apps without a verified domain have no proxy route; only the health check protects them.
