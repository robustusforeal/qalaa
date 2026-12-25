# Gradual rollout

A gradual rollout gives a new version a share of the requests first, so a bad version reaches only some visitors.

## Start one

In the deploy form of the app page, choose **Share of requests for the new version** (5, 10, 25, 50 or 75 percent) and deploy. The new container is started and health checked as usual. It then receives that share while the current container keeps the rest.

Tick **Keep each visitor on the same version** to split by client address. Without it each request is split on its own. Visitors behind one shared address move together, and a visitor can change version when you change the share.

## Change, promote or abort

The section **Gradual rollout** on the app page shows the share and has three controls, for the Owner and Admin roles:

- **Change the share**: rewrites the proxy routes.
- **Send all requests to the new version**: the new container becomes the current one and the old one is removed.
- **Abort**: all requests go back to the old container and the new one is removed. The deployment is recorded as failed, so it is not offered as a rollback target.

If the proxy cannot be updated, nothing changes and the rollout stays open. Each step is in the audit log (`rollout.start`, `rollout.step`, `rollout.promote`, `rollout.abort`).

## Limits

- The app needs a running version and a verified domain, and its server must use `qalaa-proxy`, not an external proxy.
- **The proxy on the server must be from this release or later.** The panel checks this: the proxy writes which route file it serves (`~/.qalaa/proxy/loaded.sha256`), and if it does not take over the split within 10 seconds the deploy fails with that reason, the new container is removed and the old version keeps all requests. Update the proxy with `scripts/proxy-update.sh` ([install.md](install.md#the-proxy-image)).
- Both versions run side by side with the same environment, volumes and database. A version that changes the database schema in a way the old one cannot read is not safe to roll out gradually.
- While a rollout is open the app cannot be deployed, rolled back, restarted or deleted. A recovery of its server aborts it.
- Jobs, logs, usage charts and monitoring follow the old container until you promote.
- Not available while deploys of the app need approval. It is offered in the panel only, not in the API or the command line tool.
