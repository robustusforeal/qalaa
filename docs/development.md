# Local development and testing

## One-command Postgres for tests

Integration tests such as the append-only audit-log test require a running PostgreSQL 14+ instance. Start a disposable Postgres 16 container with Docker:

```bash
docker run -d --name qalaa-postgres \
  -e POSTGRES_USER=qalaa \
  -e POSTGRES_PASSWORD=ci-only-password \
  -e POSTGRES_DB=qalaa_test \
  -p 5432:5432 \
  postgres:16
```

Wait until Postgres accepts connections:

```bash
docker exec qalaa-postgres pg_isready -U qalaa
```

## Running the test suite

Export the test database URL in your shell:

```bash
export QALAA_TEST_DATABASE_URL="postgres://qalaa:ci-only-password@localhost:5432/qalaa_test"
```

On Windows PowerShell:

```powershell
$env:QALAA_TEST_DATABASE_URL="postgres://qalaa:ci-only-password@localhost:5432/qalaa_test"
```

Run the ignored Postgres tests in `qalaa-core`:

```bash
cargo test -p qalaa-core -- --ignored
```

Run the web crate tests (including translation key checks):

```bash
cargo test -p qalaa-web
```

Run the full workspace test suite (excluding `qalaa-proxy`, which builds on Linux only):

```bash
cargo test --workspace --exclude qalaa-proxy -- --include-ignored
```

## End to end deploy

`scripts/e2e/deploy.sh` runs a real deploy: it builds the panel, starts Postgres and a throwaway server (`docker:dind` with `sshd`, privileged), signs in, adds the server, creates the `whoami` app, attaches a domain and deploys. It passes only if the deployment succeeded with the pinned digest, the container answers its health path from another container on the `qalaa` network, and `routes.json` on the server points the domain at it. On failure it prints the panel log and the logs of both containers.

```bash
sh scripts/e2e/deploy.sh
```

It needs Linux with Docker, cargo, curl, python3 and openssl, and root or passwordless sudo (it adds one line to `/etc/hosts` and removes it again). Run it on a machine you can throw away.

To see it fail, point the health check at a path that `whoami` refuses (it answers `/echo` with 400):

```bash
E2E_HEALTH_PATH=/echo sh scripts/e2e/deploy.sh
```

The `End to end` workflow runs it on every pull request, on `main` and nightly. The proxy itself is not started, so this checks the route file, not traffic through the proxy.

## Migrations

Migrations are plain SQL files in `crates/qalaa-core/migrations`, named `NNNN_name.sql`, and applied with `sqlx::migrate!` when the panel starts. See [decisions/0001-i18n-and-migrations.md](decisions/0001-i18n-and-migrations.md).

**The numbers have gaps.** The numbers 0014, 0015, 0018, 0019 and 0021 are not used. No file with those numbers exists in the git history of this repository, so the reason is not recorded here. The gaps are harmless: the test `migration_numbers_are_unique_and_strictly_increasing` in `crates/qalaa-core/tests/migrations_apply.rs` only requires that each number has four digits, is unique, and is higher than the one before it. Do not fill a gap and do not renumber a file.

**Choose the next number.**

1. List the folder and take the highest number, then add one. At the time of writing the highest is `0042`, so the next free number is `0043`.
2. Use a short name in lower case with underscores, for example `0043_domain_notes.sql`.
3. Write a comment at the top that says what the migration does and how to undo it by hand.

**Two branches take the same number.** The second branch to merge must renumber its file to the next free number after the merge, before it is merged. The test above fails when two files share a number, so CI catches it.

**Never edit an applied migration.** The panel stores a checksum of each file it applied, and `sqlx` refuses to start when the checksum of an applied file changes. To change the schema, add a new file. Changes must keep the previous release working (add first, remove later).

**Check it.** The test `every_migration_applies_to_an_empty_schema_and_twice_changes_nothing` applies every file to an empty schema. It needs a database: see "One-command Postgres for tests" above. Run a new migration inside `BEGIN ... ROLLBACK` on a copy of the data before it goes to a real panel.

## Benchmarks

`crates/qalaa-core/benches/hot_paths.rs` times five hot paths with the standard library only (no benchmark crate): parsing a route file at the 1000 route limit, `monitor::parse::parse_snapshot` on 50 containers and 10 mounts, the cron next-run search, an i18n key lookup and `activity::Filter::parse`. The inputs are the ones the unit tests use.

```
cargo bench -p qalaa-core --bench hot_paths
```

It prints the mean time per call. CI only builds it (`cargo bench --workspace --no-run`) so it cannot rot; it does not fail on a slow run, because shared runners are too noisy for a threshold. Run it before and after a change to one of these paths on the same machine and compare the two numbers. Rough marks on a laptop: the route file parse in the low milliseconds, the snapshot in tens of microseconds, the others in microseconds or less. A change that makes one of them ten times slower needs a reason in its description.

## Coverage

CI runs a separate job, `coverage`, that nothing requires: it never blocks a merge. It prints the total line coverage of the workspace (without `qalaa-proxy`) in the job summary and keeps the HTML report as the artifact `coverage-html`. To get the same locally you need `cargo-llvm-cov` and the `llvm-tools-preview` component, and the test database from above:

```bash
cargo llvm-cov --workspace --exclude qalaa-proxy --html -- --include-ignored
```

The report is `target/llvm-cov/html/index.html`.
## Fuzzing

The `fuzz/` directory is a separate `cargo-fuzz` crate with its own workspace, so
`cargo test --workspace` never builds it. It needs a nightly toolchain:

```bash
cargo install cargo-fuzz
cargo +nightly fuzz list
```

| Target | What it checks |
|--------|----------------|
| `import_parse` | `import::parse` on arbitrary text never panics |
| `decide_push` | a `Build` decision holds a full lowercase commit id, and only for its own branch |
| `docker_output` | the Docker output parsers never panic and only return ids and names the removal commands accept |
| `route_config` | `RouteConfig::parse` never panics, and `render` then `parse` gives the same routes |

Seed inputs are in `fuzz/seeds/<target>/`. Copy them into the corpus and run a target:

```bash
mkdir -p fuzz/corpus/route_config && cp fuzz/seeds/route_config/* fuzz/corpus/route_config/
cargo +nightly fuzz run route_config -- -max_total_time=600
```

A crash is saved under `fuzz/artifacts/<target>/`. CI builds every target and runs each for
one minute (`fuzz` job in `.github/workflows/ci.yml`).

## Cleanup

Stop and remove the local test container when finished:

```bash
docker rm -f qalaa-postgres
```
