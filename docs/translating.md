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

The code was written for two languages. Adding a third needs more than a new file, because the language link on each page toggles between the two (`Locale::other()`). Steps, in order:

1. **Create the catalog.** Copy `en.json` to `locales/<code>.json` and translate every value. Keep every key and every placeholder.
2. **Register it in `i18n.rs`.**
   - Add a variant to `Locale`, and its arms in `code()` and `dir()` (use `rtl` or `ltr`).
   - Add `pub const XX_JSON: &str = include_str!("../locales/<code>.json");`.
   - Load it in `catalogs()` and return it from `t()`.
3. **Choose the language.** In [`crates/qalaa-web/src/web/ctx.rs`](../crates/qalaa-web/src/web/ctx.rs), `locale_of` reads `?lang=en`, `?lang=ar` and the `qalaa_lang` cookie, and everything else is Arabic. Add the new code there.
4. **Replace the toggle.** `Locale::other()` returns the one other language. It is used by the language link in the sidebar and header (`web/sidebar.rs`, `web/common.rs`, `web/status.rs`). With three languages you need a list of languages instead. The text `nav.language` is the link text.
5. **Fix the matches.** Other code matches on `Locale`. For example `web/apps.rs` picks `desc_ar` or `desc_en` of a template. The compiler lists every match that is no longer complete. Templates ([`templates.rs`](../crates/qalaa-core/src/templates.rs)) and the demo data need texts for the new language too.
6. **Extend the tests.** The checks below read only `AR_JSON` and `EN_JSON`. Add the new catalog to each of them.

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
