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
\$env:QALAA_TEST_DATABASE_URL="postgres://qalaa:ci-only-password@localhost:5432/qalaa_test"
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

## Cleanup

Stop and remove the local test container when finished:

```bash
docker rm -f qalaa-postgres
```
