# 0001: i18n approach and migration tool

Status: accepted (phase 0)

## Context

Qalaa needs Arabic (RTL) and English from day one, a CI check that fails on a missing translation key, and schema migrations that are plain SQL and can be dry-run in a transaction.

## Decision

### i18n: flat JSON catalogs and a tiny in-house lookup

- Catalogs are `crates/qalaa-core/locales/ar.json` and `en.json`, embedded with `include_str!`.
- `qalaa_core::i18n::t(locale, key)` returns the text, or the key itself when missing so a gap is visible.
- Checks: `parity` compares the two catalogs, and a test in `qalaa-web` requires every key literal used in the UI source to exist in both languages. CI runs both.
- Layout direction comes from `Locale::dir()`, and CSS uses logical properties.

Considered: `leptos_i18n` (compile-time keys, richer features). It adds macro and build-time weight and ties catalogs to the UI crate. A flat catalog is about 100 lines, has no extra dependency, works the same on the server and in WebAssembly, and keeps the parity check trivial. Revisit when we need plurals or interpolation.

### Migrations: sqlx migrations

- Plain `.sql` files in `crates/qalaa-core/migrations`, applied with `sqlx::migrate!`.
- Queries use the runtime API, not compile-time checked macros, so building does not need a live database.
- Plain SQL runs inside `BEGIN ... ROLLBACK` for the dry-run required before production changes.

Considered: Diesel migrations (tied to Diesel), refinery (fewer features around checksums). sqlx is already our database driver.

## Consequences

- Adding a language means adding one JSON file and one `Locale` variant.
- No plural or interpolation support yet; keep strings simple.
- Migrations are forward-only and must be backward compatible (expand, then contract).
