# Roles and permissions

Qalaa has three roles: **Owner**, **Admin** and **Viewer**. Every role needs two-factor sign-in. One function decides what each role may do: `allowed` in [`crates/qalaa-core/src/auth/policy.rs`](../crates/qalaa-core/src/auth/policy.rs). A new action is allowed for nobody until it is listed there, and every handler checks it on the server. Hiding a button in the page is never the only protection.

The same policy applies to API tokens. A token has a role, and what it may do through the [API](api.md) is decided by the same table.

## What each role can do

Each row is one `Action` in `policy.rs`. "Yes" means the role passes `allowed`.

| Action | What it covers | Owner | Admin | Viewer |
|--------|----------------|:-----:|:-----:|:------:|
| `ViewServers` | See the server list and server pages | Yes | Yes | Yes |
| `ManageServers` | Add, change and remove servers | Yes | Yes | No |
| `ForgetServers` | Forget a lost server with everything on it | Yes | No | No |
| `ManageUsers` | Invite, disable and reset users | Yes | No | No |
| `ViewApps` | See apps and their deployments | Yes | Yes | Yes |
| `ManageApps` | Create apps and deploy them | Yes | Yes | No |
| `ManageAlerts` | Send the test alert mail | Yes | No | No |
| `ViewBackups` | See backups, drills and the audit export status | Yes | Yes | Yes |
| `ManageBackups` | Storage settings, targets, "back up now", "restore drill now" | Yes | Yes | No |
| `DownloadBackups` | Download a decrypted backup | Yes | No | No |
| `RestoreBackups` | Restore a backup into the live database | Yes | No | No |
| `ViewMonitoring` | Monitoring overview, alert rules and alert history | Yes | Yes | Yes |
| `ManageMonitoring` | Add, remove, enable and disable alert rules | Yes | Yes | No |
| `OpenTerminal` | The container terminal and its recordings | Yes | No | No |
| `ViewLogs` | App container logs, shown and followed live | Yes | Yes | No |
| `ManageAppearance` | Accent color, theme, density and panel name | Yes | No | No |
| `ManageTokens` | Create and revoke API tokens | Yes | Yes | No |
| `ManageDeployPolicy` | Approval and freeze rules of an app's deploys | Yes | No | No |
| `ManageOidc` | Sign-in with an OpenID Connect provider | Yes | No | No |
| `ManageDns` | The DNS provider token | Yes | No | No |

Logs are closed to the Viewer because an app can print secrets into them. Deploy rules are Owner only because an Admin who could switch them off could approve their own deploys.

## Extra rules on top of the table

- **Terminal.** The Owner also needs a recent confirmation: a second-factor code or the password, at most 5 minutes old. This applies to the terminal pages, the recordings and the WebSocket upgrade (`terminal::guard`). See [monitoring.md](monitoring.md).
- **Panel update.** `ManageUpdates` is Owner only: it replaces the program that runs everything else. See [self-update.md](self-update.md). Promoting an app between environments needs `ManageApps`, like a deploy. See [projects.md](projects.md).
- **Restore.** `RestoreBackups` is Owner only, and the restore page asks for the same recent confirmation as the terminal. See [backups.md](backups.md).
- **Lasting access and data.** An Owner creating an API token that never expires, or downloading a decrypted backup, is asked for the same recent confirmation as the terminal. Tokens with an expiry, and an Admin's own tokens, need none.
- **API tokens.** An Admin sees and revokes only their own tokens. The Owner sees and revokes all of them. A token never has a role higher than the person who created it, and at use time it has the lower of its own role and its creator's current role. See [api.md](api.md#tokens).
- **App limit.** A user or token can be limited to chosen apps, on top of the role. See [app-permissions.md](app-permissions.md).
- **Disabled users.** A disabled user cannot sign in with any method, whatever the role. See [install.md](install.md#disable-a-user).

## Related pages

- [API tokens and roles](api.md#tokens)
- [Threat model](threat-model.md), row "Privilege escalation between roles"
- [Design document](DESIGN.md) (Arabic), section 7.1
