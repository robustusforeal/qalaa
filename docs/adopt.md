# Adopting a running container

A server often holds containers that someone started by hand. Qalaa can list them and register one as an app, so you can see it in the panel and deploy to it. Adopting changes nothing on the server. This page says what is read, what is written, and why an adoption can be refused.

The code is in [`crates/qalaa-web/src/web/servers/containers.rs`](../crates/qalaa-web/src/web/servers/containers.rs), [`crates/qalaa-ssh/src/adopt.rs`](../crates/qalaa-ssh/src/adopt.rs) and [`crates/qalaa-core/src/apps/adopt.rs`](../crates/qalaa-core/src/apps/adopt.rs).

## Where to find the list

Open **Servers** and press **Containers** on the server's row. The page is titled "Unmanaged containers". It lists the running containers on that server that Qalaa did not start: name, image, ports and status. Every role that can see servers can read the list. Only the Owner and Admin (`ManageApps`, see [roles.md](roles.md)) see the **Adopt as an app** button.

A container is left out of the list when:

- it carries the label `qalaa.managed=true`, which every container Qalaa starts has (apps, stack services and managed databases);
- it belongs to a compose stack (its name starts with `qalaa-stack-`), including one deployed before stack services were labelled;
- its name does not follow the container name rule: 1 to 128 characters, starting with a letter or digit, then letters, digits, `_`, `.` or `-`;
- its image is empty or longer than 256 bytes.

If the list cannot be read, the page says "The containers could not be listed from the server".

## What is read from the container

When you press **Adopt as an app**, the panel posts only the container name. It then reads the container again from the server, so a forged form cannot choose the image. It runs one read-only `docker inspect` of the container and one of its image, and takes:

- the image repository, for example `ghcr.io/acme/web`;
- the image's registry digest, for example `sha256:...`;
- the TCP ports the image declares (`EXPOSE`). UDP ports are ignored;
- the paths inside the container where a volume or a host directory is mounted (a tmpfs is left out).

The container's environment variables are never read.

## When a port is asked for

- **Exactly one TCP port declared.** The panel uses it and shows no form. A port you type is ignored in this case.
- **No port or several ports declared.** The panel cannot tell which one the app listens on. It shows a small form that lists "Ports the image declares" and asks for the internal port (1 to 65535) and a health path. The health path defaults to `/` and must start with a slash.

## When the container has mounts

The panel lists the mount paths and asks you to tick a box that says you understand. Nothing is registered without it. Qalaa does not copy the mounts: the first deploy starts a new container without them, so set up [volumes](volumes.md) for the app before you deploy it. The acknowledged paths are kept in the `container.adopt` audit row.

## What adopting changes, and what it does not

Adopting writes one row in the panel's database: an app with the container's image repository, its digest, the port and the health path, and an empty environment. It also writes an audit row, `container.adopt`.

On the server nothing changes. The container is not stopped, restarted, renamed or relabelled. The app starts with no environment variables, because the real ones were never read.

The first deploy of the app **replaces** the adopted container with one that Qalaa starts, from the digest the app holds. Add the app's secrets before that first deploy, or the new container starts without them. See [deploy-rules.md](deploy-rules.md) for deploy rules.

The app name comes from the container name: lower case, with every other character turned into a hyphen, a letter first, at most 40 characters. If that name is taken, the panel adds four characters of the app id once. If that is taken too, the adoption is refused.

## Refusals

| What you see | Cause |
|--------------|-------|
| "The image of this container has no registry digest, for example because it was built on the server, so it cannot be adopted. Push the image to a registry and run the container from there." | The image has no repo digest. An image that was built on the server, or one that never came from a registry, has none. Qalaa deploys by digest only. |
| The form asks for the port and says "Qalaa could not tell which port the app listens on" | No declared TCP port, or more than one. Enter the port. |
| "The port is not valid" | The port you typed is not a whole number from 1 to 65535. |
| "The health path must start with a slash and use only letters, digits and the characters / . _ ~ -" | The health path is not valid. |
| "This container is no longer running, or it is now managed by Qalaa." | The container stopped, was removed or was started by Qalaa between listing and adopting. |
| "This container is already registered as an app." | An app on this server already has this container as its current container. |
| "An app with this name already exists" | The derived name and the suffixed name are both taken. |
| "The container could not be inspected on the server" | The inspect output was not understood, the command failed, or it took longer than 20 seconds. The panel accepts only a small, plain output: at most 16 KiB and 128 lines, no control characters, `PORT/tcp` style port lines, and digests that pass the same checks as any other digest. Anything else is refused and nothing is invented. |
| Container name refused | A name that fails the container name rule is refused before any command is built, and such a container is never listed. |

To fix "no digest": push the image to a registry, pull it on the server by that name, and run the container from the pulled image. Then adopt it.

## Related

- [monitoring.md](monitoring.md) for what the cleanup never removes: the current container of an adopted app is kept, even though it carries no label.
- [what-runs-on-your-servers.md](what-runs-on-your-servers.md) for the exact commands.
