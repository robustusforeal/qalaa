# One-click templates

"New from a template" (Apps page, then "New from a template") lists a small built-in
catalogue. It is compiled into the panel and never fetched.

## Apps

Seven stateless apps (a test web server, a static page server, a diagram editor, and
similar). Picking one opens the normal new-app form pre-filled with the image repository,
port, health path and environment. You still choose the name and the server and paste the
digest of the pinned tag, so a template can never deploy anything the manual form could not.
Variables marked as generated (for example a secret key) get a fresh random value from the
panel's secret helper when the app is created; they are never shown.

## Databases

PostgreSQL, MySQL and Redis are templates too. Picking one opens the managed database
form with the engine selected. You enter a name and a server; the database is created
the same way as from the Databases page: a pinned image digest, a named volume for its
data, no published port, and a generated password shown once.

## Not included

Apps that need a persistent volume of their own (an uptime monitor, a file sync service
and similar) are not offered yet, because the app deploy path runs one container without
volume mounts. They will be added when app volumes exist.

## Adding or changing a template

Edit `crates/qalaa-core/src/templates.rs` (apps) or `crates/qalaa-core/src/database.rs`
(engines). Every image needs a pinned tag. The unit tests check the repository, tag,
port, health path, environment and, for engines, the digest, data directory and password
variable. New text goes in both `locales/en.json` and `locales/ar.json`.
