# Command line: `qalaa`

A small client for the [API](api.md). It lets a terminal or a script list apps, deploy an image
digest, roll back and read a deployment's status. It calls only endpoints that exist today.

## Build

```sh
cargo build --release -p qalaa-cli      # target/release/qalaa
```

No OpenSSL: TLS is rustls.

Prebuilt binaries come with every release, each with its line in `SHA256SUMS` (verify them as in [release.md](release.md)):

| File | Platform |
|------|----------|
| `qalaa-cli-X.Y.Z-macos-aarch64.tar.gz` | macOS on Apple silicon |
| `qalaa-cli-X.Y.Z-macos-x86_64.tar.gz` | macOS on Intel |
| `qalaa-cli-X.Y.Z-windows-x86_64.zip` | Windows 64-bit (`qalaa.exe`) |
| `qalaa-X.Y.Z-linux-x86_64.tar.gz`, `qalaa-X.Y.Z-linux-aarch64.tar.gz` | Linux: `qalaa` sits next to `qalaa-web` and `qalaa-proxy` |

The release build starts each archive once with `qalaa --help` before it keeps it. The installer script installs the panel and the proxy only; it does not install `qalaa`.

## Configuration

| Source | Used for |
| --- | --- |
| `QALAA_URL` | the panel address, `https://panel.example.com` |
| `QALAA_TOKEN` | an API token (`qlk_...`), see [Tokens](api.md#tokens) |
| `qalaa login` | saves both in a file, for later runs |

The environment wins over the saved file, with one exception: the saved token is sent only to the address it was saved for. If `QALAA_URL` names another address and `QALAA_TOKEN` is not set, the command stops with exit code 1. In CI set the two variables and skip `login`.

```sh
printf '%s' "$TOKEN" | qalaa login --url https://panel.example.com
```

`login` reads the token from **stdin**, never from an argument (arguments end up in shell
history and the process list). Typed by hand, the token is shown as you type. It calls the API
once and saves nothing if the token does not work.

Rules the tool enforces:

- The address must be `https`. `http` is accepted only for `localhost`, `127.0.0.1` and `[::1]`, so the token never crosses a network in clear text. No credentials, query or fragment in the address.
- No redirect is followed, so the token cannot be sent to another address.
- The token is never printed and never part of an error message. It travels only in the `Authorization` header.

### Where the token is saved

`credentials.json` in the config directory (override with `QALAA_CONFIG_DIR`):

| OS | Directory | Protection |
| --- | --- | --- |
| Linux, macOS | `$XDG_CONFIG_HOME/qalaa` or `~/.config/qalaa` | directory `0700`, file `0600`; a file readable by others is refused |
| Windows | `%APPDATA%\qalaa` | the per-user default ACL of the directory |

By default the token sits in that file. `qalaa logout` removes the saved login.

### Keeping the token in the OS keychain

A build with the optional `keychain` feature can keep the token in the OS keychain (macOS
Keychain, Windows Credential Manager, Linux Secret Service) and only the address in the file:

```sh
cargo install --path crates/qalaa-cli --features keychain
printf '%s' "$TOKEN" | qalaa login --url https://panel.example.com --store keychain
```

- `--store file` (the default) and a build without the feature behave as before.
- The file then holds the address and a `keychain` marker, never the token. The token is never printed.
- If no keychain can be used (no Secret Service on a server, a locked session), `login` says why on stderr and saves the token in the file instead. Nothing is lost, and you can retry later.
- `qalaa logout` removes the keychain entry (when that is where the token is) and the file. Logging in again with `--store file` also removes the old keychain entry.
- `QALAA_TOKEN` still wins over both. Build note: on Linux the `vendored` backend compiles libdbus, so the build needs a C compiler.

## Commands

```text
qalaa login [--url URL] [--store file|keychain]
qalaa logout
qalaa apps [--json]
qalaa status APP [DEPLOYMENT] [--json]
qalaa deploy APP --digest sha256:HEX [--key KEY] [--wait [--timeout SECS]] [--json]
qalaa rollback APP --deployment ID [--key KEY] [--wait [--timeout SECS]] [--json]
qalaa --version
```

- `APP` is an app id or an exact app name (case sensitive, no partial match). An id costs one request. A value that is not an id, or an id the panel does not know, is looked up with `GET /api/v1/apps?name=`. No app with that name, or more than one, exits `1` with a message. `DEPLOYMENT` is an id (see `qalaa status APP`).
- `deploy` and `rollback` print only the deployment id on stdout, so `dep=$(qalaa deploy ...)` works. `--digest` is `sha256:` and 64 **lower case** hex characters, as the server requires; anything else exits `2` before any request.
- `--key` is the idempotency key: a retried job with the same key does not deploy twice ([API](api.md#deploy)). When the key was used before, the server answers 200 and the id printed is the existing deployment; the tool says so on stderr, so stdout still holds only the id.
- `--wait` polls every 2 seconds until the deployment ends. It exits `1` when the deployment fails or `--timeout` (default 600 seconds) passes. A transport error or a 5xx answer while polling is tolerated twice in a row; the third in a row exits `1` with that error. A good answer resets the count. A 4xx answer ends the wait at once, and the deploy request itself is never retried. The timeout covers the whole wait. `--timeout` without `--wait` is a usage error (exit `2`), so a script never believes a command is bounded when it is not.
- `--json` prints the API answer as it is. On `deploy` and `rollback` it replaces the id: with `--wait` it is the final deployment object (after the wait ended), without it the answer to the request. Nothing else goes to stdout, and the exit codes do not change.
- In the `apps` and `status` tables the digest is shortened to `sha256:` and the first 12 hex characters (a prefix of the real value); `--json` always has the whole digest.
- `qalaa --version` (or `-V`) prints `qalaa X.Y.Z` and exits `0` without reading any configuration.

```sh
export QALAA_URL=https://panel.example.com QALAA_TOKEN=qlk_...
dep=$(qalaa deploy "$APP_ID" --digest "$DIGEST" --key "$CI_PIPELINE_ID" --wait) || exit 1
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | failure: the server refused, cannot be reached, bad configuration, the deployment failed or timed out |
| 2 | wrong command line |

GitHub Actions users can use the [deploy action](../.github/actions/deploy/README.md) to call the same API and fail the job when a deployment fails.

With `--wait`, the deployment id is written to stderr as soon as the panel accepts it, so a
job that fails or times out can still run `qalaa status APP ID`.

`qalaa logs APP [--tail N]` prints the last lines of the running container (N from 1 to 2000),
with control characters removed; `--json` gives the API answer. It needs an Admin or Owner token.

`qalaa status APP ID` also prints the error text and log of a failed deployment when the token is
an Admin or Owner one.

## Gaps

- **`rollback` by digest or "previous"**: the API rolls back to a named earlier deployment, so that is what `--deployment` takes. Find it with `qalaa status APP`.
- **Binaries**: not signed separately on macOS or Windows (no notarization or Authenticode). The checksum list is signed, see [release.md](release.md). The installer script does not install `qalaa`.
- **OS keychain**: opt-in through the `keychain` feature, see above. The release builds do not include it.
