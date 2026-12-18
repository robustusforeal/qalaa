# Projects and environments

A project groups apps into named environments, such as `staging` and `production`. Every app
belongs to exactly one environment of one project. Existing apps sit in the project `default`,
environment `production`, so nothing changes until someone creates a project.

Secrets, environment values and domains stay per app. They never move between environments
unless someone copies them on purpose.

## Twins

An app name is unique across the panel (containers, volumes and domains are built from it), so
the staging copy of `web` has another name, for example `web-staging`. What links the two is the
**component name**: the name an app has inside its project. Two apps are twins when they are in
the same project, in different environments, and have the same component name. When no component
name is set, the app name is the component name.

## Pages

- Projects: the list, and a form to create a project (Owner and Admin). A new project starts with
  the environments `staging` and `production`.
- A project page: its environments, its apps with their environment, server and running image,
  a form to add an environment, and a form to put an app into an environment with an optional
  component name.
- The projects pages are closed to users who are limited to chosen apps.

## Promote

The button next to a running app deploys the exact image digest that runs in it to its twin in the
chosen environment. Nothing is rebuilt. The panel refuses, with a message, when:

- the target environment is the app's own, or belongs to another project;
- the app is not running;
- there is no twin in the target environment (nothing is created for you);
- the twin uses a different image repository, or already runs this digest;
- the app has a deployment waiting or running (its digest may not be the one that ends up serving);
- the twin is a managed database.

A promotion goes through the same approval and freeze rules as a deploy of the twin, and is a
normal deployment of the twin: it appears in its history and can be rolled back. A user who is
limited to chosen apps needs access to the source app, and the twin must be one of theirs.
It is recorded as `app.promote` (when the twin needs an approval, at the time of the request, with
`awaiting_approval`; the start of the deployment is also recorded as `deploy.start`), project and environment changes as `project.create`,
`project.env_create` and `app.environment_set` (see [audit-actions.md](audit-actions.md)).
