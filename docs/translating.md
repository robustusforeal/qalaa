# Translating the interface

The panel ships Arabic (right to left, the default) and English. Why it uses plain JSON catalogs and no i18n crate is in [decisions/0001-i18n-and-migrations.md](decisions/0001-i18n-and-migrations.md). This page says how to fix a text, and how to add a third language.

> **Untested.** The steps for a new language were written from reading the code. They were not tried on a scratch branch. The commands for the checks are the ones in [CONTRIBUTING.md](../CONTRIBUTING.md).

## How the catalogs work

- The catalogs are [`crates/qalaa-core/locales/ar.json`](../crates/qalaa-core/locales/ar.json) and [`en.json`](../crates/qalaa-core/locales/en.json). Each is a flat object: a key such as `domains.add` and a text.
- They are embedded in the binary with `include_str!` in [`crates/qalaa-core/src/i18n.rs`](../crates/qalaa-core/src/i18n.rs). There is no file to ship at run time.
- `t(locale, key)` returns the text. A missing key returns the key itself, so a gap is visible on the page, and the checks below make sure it cannot be released.
- A text may hold `{name}` placeholders. Both languages must have the same set for a key.
- English is the reference for the checks that look for unused keys.

## Fix or add a text

1. Edit the key in both files, in the same change. A key in only one language fails CI.
2. Add a key by using it in the Rust source as a quoted literal, for example `t(l, "domains.add")`, and adding it to both files.
3. Remove a key when you remove the last use. A key that no source mentions fails the unused key check, unless code builds it at run time from a prefix. Then the prefix must be listed in `DYNAMIC_PREFIXES` in `crates/qalaa-web/tests/i18n_keys.rs`.

## Style rules for Arabic text

These rules are in [CONTRIBUTING.md](../CONTRIBUTING.md).

- Write Modern Standard Arabic.
- Do not use two hyphens in a row, two underscores in a row, or a long dash (the em dash or the en dash). The test `arabic_text_avoids_banned_marks` fails on all of them.
- Use `-` alone for an empty table cell.
- Keep technical names as they are: file names, environment variables, commands and product names stay in Latin letters.

## Right to left and left to right fragments

- The page sets `lang` and `dir` on the `<html>` element from the locale (`Locale::code()` and `Locale::dir()`).
- The style sheet uses logical properties (`margin-inline`, `padding-inline`, `inset-inline-start`, `text-align: start`), so the layout mirrors without a second style sheet.
- Fragments that are always left to right, such as host names, digests, connection strings and commands, are rendered with `dir="ltr"` or the `mono` class. The `mono` class sets `direction: ltr` and `unicode-bidi: isolate`, so they do not scramble the text around them. Keep such values out of the catalog text where you can, and put them in the page code.
- Code blocks and the log views are left to right in every language.

## Add a third language

Languages are one table, `LOCALES` in [`i18n.rs`](../crates/qalaa-core/src/i18n.rs). Steps, in order:

1. **Create the catalog.** Copy `en.json` to `locales/<code>.json` and translate every value. Keep every placeholder; a key you leave out shows the English text.
2. **Register it in `i18n.rs`.**
   - Add a variant to `Locale`, add it to `Locale::ALL` (without it the language cannot be chosen by code, header or the switcher), and give it the next number in `Locale::index`, which must match its position in `LOCALES`.
   - Add `pub const XX_JSON: &str = include_str!("../locales/<code>.json");` and a row in `LOCALES`: code, name of the language in itself, direction, plural rule, font stack, the language subtags it accepts, the catalog and its baseline.
3. **Baseline.** Create `locales/baseline/<code>.txt` with one key per line, the keys the catalog carries today. A test fails when a catalog loses one of them.
4. **Plural keys.** The plural forms come from the row's `PluralRule`. Add the keys of every form it returns (for example `home.srv.ago.hours.other`) to the reference catalog and the new one.
5. **Fix the matches.** Other code matches on `Locale`; the compiler lists every match that is no longer complete. Templates ([`templates.rs`](../crates/qalaa-core/src/templates.rs)) and the demo data need texts for the new language too.

The switcher, the cookie, the `Accept-Language` negotiation and the typography hooks read the table, so they need no change.

## Checks CI runs

| Check | Command | What it does |
|-------|---------|--------------|
| Catalog parity | `cargo test -p qalaa-core i18n` | Same keys, no empty values, same placeholders in both catalogs. |
| Keys used in code | `cargo test -p qalaa-web --test i18n_keys` | Every key literal in the UI source exists in both catalogs. No key is left unused. Dynamic prefixes still match a key. The Arabic text has no banned marks. |

Run them before you push. Heavy builds are slow on small machines: run one cargo job at a time.

## Things a translator should know

- A page shows the key when a text is missing. Search the page for text that looks like `domains.add` to find a gap.
- Panel messages for the API are fixed English text and are not translated (see [api.md](api.md)).
- The public status page and the maintenance page of the proxy have their own text. The maintenance page is in English and Arabic in `crates/qalaa-proxy/src/router.rs`.
