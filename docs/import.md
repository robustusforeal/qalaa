# Import from another panel

Apps and their env variables can be brought over from another panel as a starting point. The
parser is our own and reads only the documented JSON shapes below. Open **Apps**, then
**Import from another panel** (Owner and Admin, the same permission as creating an app).

## What happens

1. Paste the JSON export and pick the server the apps will be registered on, then **Preview**.
2. The preview lists what will be created (name, image, port, number of env variables) and what
   is skipped, each with its reason. No env value is ever shown.
3. **Create these apps** registers them. Only database rows are written. Nothing is deployed,
   started or pulled, no container is touched, and the file never causes a network request.
4. One audit entry `app.import` records the server, the created names and the counts, never a value.

The input is limited to 1 MiB and 200 entries. The preview hands the plan to the apply step as a
sealed field (AES-GCM with `QALAA_SECRET_KEY`, bound to your user, valid for 15 minutes), so the
apply step trusts only what the preview computed and the page never echoes the file back.
Env values are sealed into the app exactly like values typed in the panel. The text is not shell
syntax: everything after the first `=` is kept as typed, so quotes stay part of the value, and a
line that starts with `export ` is refused.

## Repeating an import

If an internal error stops an import half way, the page says so and lists the apps already created, and
the audit entry records a failure with their names. Those apps stay; import the same file again to add
the rest.

The app name is its identity. An app whose name already exists is skipped with "already exists",
so importing the same file twice creates nothing twice, even if two imports run at once (the
unique index decides). A changed value in a re-imported file does not overwrite the existing app.

## Accepted shapes

Detection is per application: an object with `dockerImage`, `appName` or `sourceType` is read as
a project export, any other as an application list.

**Project export** (a list of projects, one project, or one application):
`name` (or `appName`), `sourceType` (must be `docker` or absent), `dockerImage`,
`env` (one string of `KEY=value` lines), `ports[0].targetPort`. Applications are found under
`applications`, also inside `environments[].applications`.

**Application list** (an application list exported from the panel's API, optionally with each
application's variables under `environment_variables` or `envs`, or `{"applications": [...]}`):
`name`, `docker_registry_image_name`, `docker_registry_image_tag` (default `latest`),
`ports_exposes` (the first port), `health_check_path`, and variables as `{key, value}` objects.
Variables marked `is_preview` are ignored.

## What is skipped, and what is not carried over

- Applications built from Git or without a registry image, Compose stacks, services and databases.
- Entries with an invalid image reference, port or name, or a second entry giving the same name.
- Env variables whose name is not `UPPER_SNAKE_CASE` or whose value has a line break, repeats, or
  exceeds the limit of 100 variables. Their count is shown.
- Domains, volumes, build settings and anything else. This is a starting point.

## Digest

Exports carry a tag, and resolving a tag would need the network, which the import never uses.
The app is registered with an all-zero placeholder digest that names no image, so it cannot be
deployed by mistake. If the image reference already includes `@sha256:...` that digest is kept.
Otherwise deploy each app with a real digest (see the app page) to start it.
