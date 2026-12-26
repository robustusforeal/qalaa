## What

## Why

## Checks

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace -- --include-ignored` (with `QALAA_TEST_DATABASE_URL`)
- [ ] New user-facing text has keys in both `ar.json` and `en.json`
- [ ] Docs updated if behavior changed
- [ ] Users notice the change: a line under `Unreleased` in `CHANGELOG.md` (with any upgrade action)
- [ ] No secrets in the change

Every commit must be signed off (DCO): use `git commit -s`.
