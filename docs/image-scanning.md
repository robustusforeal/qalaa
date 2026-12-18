# Scan an image before it is deployed

An image can carry known vulnerabilities in its packages. With a scan rule the panel reads the
image for them on the app's own server before the new container starts, shows the counts by
severity on the app page, and can refuse the deploy.

## How it runs

1. The panel pulls the image on the server, as for any deploy.
2. It exports the image to a private temporary directory on that server with `docker save`.
3. It runs the scanner image once with `docker run`: read-only root, all capabilities dropped,
   `no-new-privileges`, a process and memory limit, the exported file mounted read-only. The scanner
   container gets **no Docker socket**. The export is done by the SSH user, so the scanner never
   needs control of the engine.
4. It reads the scanner output, removes the temporary directory and goes on, or refuses.

The image is never sent anywhere. The only traffic the scanner makes is what it needs to
refresh its own vulnerability data. That data lives in the named volume `qalaa-scanner-cache` on the
server, so it is refreshed by the scanner on its own schedule, not for every scan.

## Set it up

1. Choose a scanner image and pin it by digest. Set `QALAA_SCANNER_IMAGE=repo@sha256:...` in the
   panel environment (see [configuration.md](configuration.md)). A tag is refused at start, so a moving
   tag can never decide what scans your images. The scanner must accept the command
   `image --input FILE --cache-dir DIR --quiet --format template --template TEXT`, and the template
   must be able to print the fields `VulnerabilityID`, `Severity`, `PkgName`, `InstalledVersion` and
   `FixedVersion` for each finding. No default is shipped, because the panel does not decide
   which digest you trust.
2. Open the app page, **Image scan** (Owner only), choose the rule and **Save the scan rule**.

| Rule | What happens |
|------|--------------|
| Off | No scan. The default. |
| Warn | The scan runs and the findings are recorded. The deploy goes ahead, even if the scan cannot run. |
| Block | The deploy is refused when a finding is at or above the chosen severity, **and also when the scan cannot run** (no scanner configured, a timeout, a scanner error). |

The severity to refuse from is Critical, High, Medium or Low. Findings of unknown severity are
counted and shown but never refuse a deploy.

## What you see

On the app page: the rule, the latest scan (time, status, counts by severity, and a list of up to 50
findings with package, installed version and fixed version), and a short line under each deployment in
the history. At most 200 findings are kept per scan, the worst first. The counts always cover all of them.
A refused deploy appears in the history with the code `scan_blocked` or `scan_unavailable` and a
message that says why and how to override.

## Override

An Owner who sees the **Deploy even if the scan rule refuses** box on the deploy form can tick it. The
deploy then runs and the scan is recorded as overridden. The audit log gets `deploy.scan_override`
only when the override changed the answer. Nobody else can tick it: a request from an Administrator
is refused and logged as `authz.denied`.

## What is not refused

- A **rollback**, automatic or by hand, and the deploy of a **recovery**, put back a version that ran
  before. They are scanned and recorded when a rule exists, but never refused.
- A deploy started by an **approved request**, by the API or by a build is refused like any other
  and has no override box. Ask an Owner to deploy from the app page instead.

## Limits

- A deploy that is refused stays refused after a panel restart in the middle of the click: the
  override is held in memory only for the moment between the click and the start of the run.
- The scan adds the time to export and read the image, up to 10 minutes, before the container starts.
- Findings of an image are as good as the scanner's data. A clean scan is not proof of no
  vulnerabilities.
- A real run needs a server with Docker and a scanner image. The panel's tests use a fake runtime
  and cover the decisions, the command text and the stored results, not a real scanner.
