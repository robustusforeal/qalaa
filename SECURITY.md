# Security Policy

## Supported versions

Qalaa is pre-alpha. Only the `main` branch is supported, and it must not be used to protect anything important yet.

## Reporting a vulnerability

Please do not open a public issue or pull request for a security problem.

Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Include what you found, how to reproduce it, and the impact you expect.

What to expect:

- Acknowledgement within 7 days.
- A first assessment within 14 days.
- Credit in the advisory if you want it, after a fix is released.

## Scope

In scope: authentication and sessions, authorization between roles, the audit log, SSH host key pinning, secret handling, the proxy, and the web panel.

Out of scope: findings that need an already compromised Owner account or server, denial of service by unrealistic traffic volumes, and issues in dependencies without a way to exploit them through Qalaa.

Known limits are listed in [docs/threat-model.md](docs/threat-model.md).

## Secrets

If you find a real secret committed to this repository, report it the same way so it can be rotated before it is discussed publicly.
