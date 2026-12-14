# Deploy from GitHub Actions

This local action calls Qalaa's existing token API to deploy a pinned image digest,
then polls for the deployment result. It returns a link to the app page and fails
the workflow when the API rejects the request, the deployment fails, or the wait
times out. It does not build or push an image.

Create an Admin or Owner API token under **API tokens** in Qalaa and store it as
`QALAA_TOKEN` in the GitHub repository secrets. Use a GitHub environment to
protect production deployments if appropriate. The action does not print the
token, follow redirects, or put it in a URL. Use HTTPS for a remote panel.

```yaml
name: Deploy
on:
  workflow_dispatch:
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      # Build and push your image first; pass its immutable digest here.
      - name: Deploy to Qalaa
        id: deploy
        uses: robustusforeal/qalaa/.github/actions/deploy@main
        with:
          url: https://panel.example.com
          token: ${{ secrets.QALAA_TOKEN }}
          app: 11111111-1111-4111-8111-111111111111
          digest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: echo "Deployment page: ${{ steps.deploy.outputs.url }}"
```

For production, pin `uses:` to a reviewed commit SHA. The digest and app ID above
are placeholders. A self-hosted runner may be necessary when the panel is private;
grant it access only to the panel. The action uses a unique idempotency key per
workflow run and attempt, so a retry within that attempt does not create a
second deployment. It waits up to 600 seconds by default (`timeout`, 1–3600).

Run the action's isolated tests with `node --test .github/actions/deploy/index.test.js`.
