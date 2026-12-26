# One-click templates

"New from a template" (Apps page, then "New from a template") lists a small built-in
catalogue. It is compiled into the panel and never fetched.

## Apps

Seven stateless apps (a test web server, a static page server, a diagram editor, and
similar) and one stateful app, WordPress, which gets a named volume for its uploads and themes
(see [volumes.md](volumes.md)). WordPress needs a MySQL database: create one from the Databases
page first and enter its host, name, user and password in the form. Picking one opens the normal new-app form pre-filled with the image repository,
port, health path and environment. You still choose the name and the server. Leave the digest
field empty and the panel reads the digest of the pinned tag from that server, with
`docker buildx imagetools inspect` (or `docker pull` where buildx is missing). The app stores
the digest and deploys by it, never by the tag. You can still paste a digest yourself, and you
must if you change the image repository.
Variables marked as generated (for example a secret key) get a fresh random value from the
panel's secret helper when the app is created; they are never shown.

The form also says how much memory and disk the template needs at least. Where monitoring has a
sample from the last ten minutes, the server list shows what is free on each server (memory, and
the root filesystem) and marks a server that may not fit. It is a warning only: you can still
install. A Docker data directory on another filesystem is not measured.

## Databases

PostgreSQL, MySQL and Redis are templates too. Picking one opens the managed database
form with the engine selected. You enter a name and a server; the database is created
the same way as from the Databases page: a pinned image digest, a named volume for its
data, no published port, and a generated password shown once.

## Not included

Only WordPress is stateful so far. More stateful entries only need a `volumes` line in the
template, because the deploy path already mounts app volumes.

## Adding or changing a template

Edit `crates/qalaa-core/src/templates.rs` (apps) or `crates/qalaa-core/src/database/mod.rs`
(engines). Every image needs a pinned tag. The unit tests check the repository, tag,
port, health path, environment and, for engines, the digest, data directory and password
variable. New text goes in both `locales/en.json` and `locales/ar.json`.
