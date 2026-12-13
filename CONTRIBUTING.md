# Contributing to Qalaa

Thank you for helping. Qalaa is pre-alpha, so small focused changes are easiest to review.

## Where to start

Issues labelled [`good first issue`](https://github.com/robustusforeal/qalaa/labels/good%20first%20issue) are small and self-contained. Comment on one before you start so two people do not do the same work. Open a draft PR early if you want feedback.

## Developer Certificate of Origin (DCO)

Qalaa uses the [DCO](https://developercertificate.org/) instead of a CLA. By signing off a commit you state that you wrote the change, or have the right to submit it under the project license (AGPL-3.0).

Add a sign-off to every commit:

```bash
git commit -s -m "fix: refuse empty host key pin"
```

This appends a line such as `Signed-off-by: Your Name <you@example.com>`. Pull requests with unsigned commits cannot be merged. If you forgot, run `git rebase --signoff main` and push again.

**No copied code.** Do not copy code from Coolify or from any project whose license is not compatible with AGPL-3.0. Ideas are fine, code is not.

## Build and test

```bash
cargo fmt --all --check
cargo clippy --workspace --exclude qalaa-proxy -- -D warnings
cargo test --workspace --exclude qalaa-proxy
```

- `qalaa-proxy` uses Pingora and builds on Unix only; CI checks it on Linux.
- The audit-log test needs a real Postgres. Set `QALAA_TEST_DATABASE_URL` and run `cargo test -p qalaa-core -- --ignored`.
- Heavy builds are slow on small machines: run one cargo job at a time.

## Rules for every change

- **No secrets in the repository**, in command-line arguments, or in logs. Read them from the environment or a file. A CI secret scan runs on every push.
- **No hardcoded UI text.** Every string shown to a user is a key in `crates/qalaa-core/locales/ar.json` and `en.json`. Add both languages in the same change; CI fails on a missing key.
- **Arabic UI text is Modern Standard Arabic.** Do not use double hyphens, long dashes or double underscores in user-facing text. Use "-" for an empty table cell.
- **Server decides.** Every handler checks the session and the permission itself. Never rely on the UI to hide an action.
- **Errors are not swallowed.** Log the detail, show the user a reason and a reference.
- Write a test with the change. Security-relevant behavior (refusals, audit, redaction) needs a test that fails on the old code.
- Keep files small and focused, prefer immutable data, avoid `unwrap` and `expect` outside tests.

## Commit messages

`type: description`, where type is one of `feat`, `fix`, `refactor`, `docs`, `test`, `chore`, `perf`, `ci`.

## Reporting security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).
