# 0001: i18n approach and migration tool

Status: accepted (phase 0)

## Context

Qalaa needs Arabic (RTL) and English from day one, a CI check that fails on a missing translation key, and schema migrations that are plain SQL and can be dry-run in a transaction.

## Decision

### i18n: flat JSON catalogs and a tiny in-house lookup

- Catalogs are `crates/qalaa-core/locales/ar.json` and `en.json`, embedded with `include_str!`.
- `qalaa_core::i18n::t(locale, key)` returns the text, or the key itself when missing so a gap is visible.
- English is the reference catalog. `t` looks a key up in the language, then in English, then returns the key itself. A catalog may be incomplete; it may not hold a key English lacks.
- The languages are one table, `i18n::LOCALES`: code, endonym, direction, plural rule, font stack, accepted language subtags, catalog file and coverage baseline. A test requires a row for every file in `locales/` and a file for every row. A catalog that is not valid JSON fails a test.
- Checks: every key literal used in the UI source must exist in `en.json`; every catalog keeps the keys of its checked-in baseline (`locales/baseline/<code>.txt`); placeholders match the reference. CI runs them.
- Negotiation order: a known `?lang=`, then the language cookie, then `Accept-Language` (primary subtag, highest quality first), then Arabic. An unknown `?lang=` is ignored. The stored per-user preference is not implemented yet.
- Plural forms come from the language's rule (`PluralRule`), not from the number alone.
- Layout direction comes from `Locale::dir()`, and CSS uses logical properties.

Considered: `leptos_i18n` (compile-time keys, richer features). It adds macro and build-time weight and ties catalogs to the UI crate. A flat catalog is about 100 lines, has no extra dependency, works the same on the server and in WebAssembly, and keeps the parity check trivial. Revisit when we need plurals or interpolation.

### Migrations: sqlx migrations

- Plain `.sql` files in `crates/qalaa-core/migrations`, applied with `sqlx::migrate!`.
- Queries use the runtime API, not compile-time checked macros, so building does not need a live database.
- Plain SQL runs inside `BEGIN ... ROLLBACK` for the dry-run required before production changes.

Considered: Diesel migrations (tied to Diesel), refinery (fewer features around checksums). sqlx is already our database driver.

## Consequences

- Adding a language means adding one JSON file, one `Locale` variant, an entry in `Locale::ALL`, its `Locale::index` number matching its row in `LOCALES`, and its baseline file. See `docs/translating.md`.
- No plural or interpolation support yet; keep strings simple.
- Migrations are forward-only and must be backward compatible (expand, then contract).
