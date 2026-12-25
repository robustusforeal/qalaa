# Audit actions

Every row in the audit log has an `action` name. This page lists each name that the panel writes. The names come from [`crates/qalaa-web/src/web/actions.rs`](../crates/qalaa-web/src/web/actions.rs). The list is checked against that file by hand: when you add a constant there, add a row here.

## Fields of a row

| Field | Meaning |
|-------|---------|
| `id` | Increasing number. |
| `at` | Time of the event (UTC). |
| `actor_kind` | `user` or `system`. |
| `actor_id` | The user id, or `anonymous` when no user is signed in. |
| `actor_role` | `owner`, `admin` or `viewer`, or empty. |
| `action` | One of the names below. |
| `resource` | What the action touched. Most rows use a prefix and an id, for example `app:<id>`, `server:<id>`, `user:<id>`, `database:<id>`, `stack:<id>`, `webhook:<id>`, `token:<id>`, `container:<id>`, `backup:<id>`, `alert:<id>`, `registry:<id>`, `session:<id>`. Some rows use a plain word such as `login`. |
| `outcome` | `success`, `denied` or `failure`. |
| `detail` | A JSON object with facts about the event. It never holds secrets. |

The log is append-only. A database trigger rejects `UPDATE`, `DELETE` and `TRUNCATE`. See [threat-model.md](threat-model.md).

## Where you can see and export it

- The **Activity** page lists the rows with filters (outcome, dates, action prefix, actor). It shows the username or token name of the actor, and the Owner can open the `detail` of a row. Its CSV download has the columns `id`, `at`, `actor_kind`, `actor_id`, `actor_role`, `action`, `resource`, `outcome`. **The `detail` column is never in the CSV.** The download holds every row that matches the filters, however many. Downloading the CSV writes an `activity.export` row.
- The daily audit export to the S3 store holds the whole row, including `detail`, as JSON lines in a gzip file that is encrypted before upload. See [backups.md](backups.md#audit-export-and-retention).

## The actions

Filter on a prefix in the Activity page, for example `deploy.` or `user.`.

### Sign-in and accounts

Sign-in, second factor, recovery, invite-accept and logout rows carry the client address as `ip` in the `detail`.

| Action | When it is written |
|--------|--------------------|
| `setup.owner_created` | The first Owner is created on `/setup`. |
| `login.success` | A sign-in succeeded (the `detail` says `oidc` for company sign-in). |
| `login.failure` | A sign-in failed. |
| `login.rate_limited` | A sign-in was refused because of too many tries. |
| `logout` | A user signed out. |
| `oidc.settings_set` | The company sign-in settings were saved. |
| `user.oidc_create` | A user was created by company sign-in. |
| `user.email_set` | A user's e-mail address was set. |
| `user.disable` | A user was disabled. |
| `user.enable` | A user was enabled. |
| `user.password_change` | A password was changed. |
| `user.language_set` | A user saved the interface language of their account. |
| `user.2fa_reset` | A second factor was reset. |
| `user.recover_enrol` | A user enrolled again with a recovery step. |
| `user.password_reset` | A one-time password reset token was made, by the Owner or the host command. |
| `user.password_reset_used` | A reset token set a new password, or a bad token was refused. |
| `2fa.enrol` | A user enrolled a second factor. |
| `user.invite` | An invitation was created. |
| `user.invite_accept` | An invitation was accepted. |
| `2fa.replace` | A user moved to a new authenticator, or was refused. |
| `2fa.recovery_codes` | A user made new recovery codes, or was refused. |
| `user.invite_revoke` | The Owner cancelled an unused invitation. |
| `invite.mail_sent` | The invitation mail was sent. |
| `invite.mail_failed` | The invitation mail could not be sent. |
| `user.role_change` | A user's role was changed. |
| `user.apps_change` | The apps a limited user may use were changed. |
| `session.revoke` | One session was ended. |
| `session.revoke_others` | All other sessions of a user were ended. |
| `authz.denied` | An action was refused by the policy. See [roles.md](roles.md). |

### Servers and SSH keys

| Action | When it is written |
|--------|--------------------|
| `server.add` | A server was added. |
| `server.edit` | A server's address was changed. |
| `server.remove` | A server was removed. |
| `server.forget` | A lost server was forgotten with everything on it. |
| `server.builder` | A server was set or unset as a builder. |
| `server.ssh_key_generate` | The panel SSH key was created. |
| `server.ssh_key_rotate_create` | A new panel key was staged. |
| `server.ssh_key_rotate_test` | The connections were tested with the staged key. |
| `server.ssh_key_rotate_switch` | The panel switched to the staged key. |
| `server.ssh_key_rotate_discard` | The staged key was discarded. |
| `container.adopt` | An unmanaged container was adopted. See [adopt.md](adopt.md). |

### Apps, deploys and rules

| Action | When it is written |
|--------|--------------------|
| `app.create` | An app was created. |
| `app.import` | Apps were imported. See [import.md](import.md). |
| `workspace.apply` | A workspace file plan was applied. See [workspace.md](workspace.md). |
| `app.restart` | An app was restarted. |
| `app.move_start` | Moving an app to another server started. See [moving-apps.md](moving-apps.md). |
| `app.move_finish` | Moving an app ended. |
| `app.health_set` | The health check settings were changed. |
| `app.limits_set` | The container limits were changed. |
| `app.volume_add` | A named volume was added to an app (also written when a template creates its volume). |
| `app.volume_remove` | A volume was detached from an app. The data stays on the server. |
| `app.delete` | An app was deleted. The detail says whether its data was deleted too. |
| `app.maintenance_set` | Maintenance mode was changed. |
| `app.auto_rollback_set` | The automatic rollback setting was changed. |
| `app.scan_policy_set` | The scan rule of an app was changed (Owner). See [image-scanning.md](image-scanning.md). |
| `app.secret_set` | An environment variable was set. |
| `app.secret_delete` | An environment variable was deleted. |
| `app.secrets_import` | Environment variables were imported. |
| `deploy.start` | A deploy started. |
| `deploy.finish` | A deploy ended. |
| `rollback.start` | A rollback started. |
| `rollback.finish` | A rollback ended. |
| `rollout.start` | A gradual rollout started. See [rollout.md](rollout.md). |
| `rollout.step` | The share of a rollout was changed. |
| `rollout.promote` | A rollout got all requests. |
| `rollout.abort` | A rollout was aborted. |
| `deploy.auto_rollback` | The automatic rollback ran. See [auto-rollback.md](auto-rollback.md). |
| `deploy.policy_set` | The deploy rules were changed. See [deploy-rules.md](deploy-rules.md). |
| `deploy.approval_request` | A deploy was held for approval. |
| `deploy.approve` | A held deploy was approved. |
| `deploy.refuse` | A held deploy was refused by a person. |
| `deploy.refused` | A deploy was refused by a rule. |
| `deploy.freeze_override` | A deploy ran in spite of a freeze. |
| `deploy.scan_override` | An Owner deployed an image although the scan rule would have refused it. See [image-scanning.md](image-scanning.md). |
| `job.add` | A scheduled job was added. |
| `job.delete` | A scheduled job was deleted. |
| `job.toggle` | A scheduled job was turned on or off. |
| `job.run` | A scheduled job run started. |
| `job.finish` | A scheduled job run ended. |
| `status.page_set` | The status page settings were changed. |

### Domains and proxy

| Action | When it is written |
|--------|--------------------|
| `domain.add` | A domain was added. See [domains.md](domains.md). |
| `domain.verify` | The DNS check ran. |
| `domain.remove` | A domain was removed. |
| `domain.access_set` | The access rules of a domain were changed. |
| `domain.limits_set` | The rate limit of a domain was changed. |
| `domain.edge_set` | The edge setting of a domain was changed. |
| `proxy.apply` | The proxy config was written to the server. |
| `proxy.mode_set` | The reverse proxy of a server was changed between the managed proxy, Caddy and Traefik. |

### DNS records

| Action | When it is written |
|--------|--------------------|
| `dns.token_set` | The DNS provider token was saved. The token is never in the detail. See [dns.md](dns.md). |
| `dns.token_remove` | The DNS provider token was removed. |
| `dns.record_create` | A DNS record was created for a domain, or creating it failed. |
| `dns.record_update` | An existing record was replaced after a confirmation, or replacing it failed or was refused. |
| `dns.record_delete` | The record of a removed domain was deleted or found already gone, or deleting it failed or was refused. |

### Builds and registries

| Action | When it is written |
|--------|--------------------|
| `build.config` | The build settings of an app were changed, including which build plan commands are overridden. See [builds.md](builds.md). |
| `build.detect` | The branch of an app was inspected to detect its build plan (*Detect now*). See [builds.md](builds.md). |
| `build.enqueue` | A build was queued. |
| `build.run` | A build started. |
| `build.finish` | A build ended. |
| `build.cancel` | A user cancelled a queued build. |
| `build.supersede` | A queued build was skipped because a newer push arrived. |
| `hook.rejected` | A push webhook was rejected. See [builds.md](builds.md). |
| `preview.settings_set` | The pull request preview settings of an app were changed. See [previews.md](previews.md). |
| `preview.create` | A preview was created for a pull request. |
| `preview.redeploy` | A new commit on a pull request queued a rebuild of its preview. |
| `preview.remove` | A preview was removed because its pull request closed or merged, or a user removed it. |
| `preview.refused` | A preview was not made: the limit was reached, the pull request came from a fork, or the name or address was taken. The row says which. |
| `registry.add` | A registry login was added. |
| `registry.remove` | A registry login was removed. |
| `project.create` | A project was created. |
| `project.env_create` | An environment was added to a project. |
| `app.environment_set` | An app was put into a project environment. |
| `app.promote` | The image running in one environment was deployed to its twin app in another environment of the same project. See [projects.md](projects.md). |
| `update.settings_set` | The Owner changed the pre-release choice of the update check. |
| `update.request` | The Owner asked for a panel update. See [self-update.md](self-update.md). |

### Databases

| Action | When it is written |
|--------|--------------------|
| `database.create` | Creating a database started. See [databases.md](databases.md). |
| `database.create_finish` | Creating a database ended. |
| `database.delete` | A database was deleted. |

### Stacks

| Action | When it is written |
|--------|--------------------|
| `stack.create` | A stack was created from a compose file. See [stacks.md](stacks.md). |
| `stack.update` | The compose file of a stack was changed. |
| `stack.deploy` | A deploy of a stack started. |
| `stack.deploy_finish` | A deploy of a stack ended. |
| `stack.stop` | A stack was stopped. |
| `stack.restart` | A stack was restarted. |
| `stack.remove` | A stack was removed. |

### Backups, recovery and audit export

| Action | When it is written |
|--------|--------------------|
| `backup.storage` | The backup storage settings were changed. See [backups.md](backups.md). |
| `backup.target_add` | A backup target was added. |
| `backup.target_remove` | A backup target was removed. |
| `backup.target_edit` | The schedule, retention or drill settings of a backup target were changed. |
| `backup.target_pause` | A backup target was paused. |
| `backup.target_resume` | A paused backup target was resumed. |
| `backup.run` | A backup started. |
| `backup.finish` | A backup ended. |
| `backup.prune` | Old backups were pruned. |
| `backup.download` | A decrypted backup was downloaded. |
| `backup.restore_start` | A restore started. |
| `backup.restore_finish` | A restore ended. |
| `backup.drill_run` | A restore drill started. |
| `backup.drill_finish` | A restore drill ended. |
| `recovery.start` | A server recovery started. See [recovery.md](recovery.md). |
| `recovery.finish` | A server recovery ended. |
| `key.rotate` | The sealing key was rotated with `qalaa-web rotate-key`. The detail holds the number of re-sealed rows per column, never a key. Written by the host command (actor `host-cli`). See [configuration.md](configuration.md#rotating-the-sealing-key). |
| `audit.export` | The audit export ran. |
| `audit.export_verify` | An audit export file was read back and checked. |

### Alerts, monitoring and webhooks

| Action | When it is written |
|--------|--------------------|
| `alert.sent` | An alert mail was sent. See [monitoring.md](monitoring.md). |
| `alert.failed` | An alert mail could not be sent. |
| `alert.test` | A test alert was sent. |
| `alert.webhook_set` | The alert webhook was set. |
| `alert.webhook_delete` | The alert webhook was deleted. |
| `alert.webhook_test` | The alert webhook was tested. |
| `alert.channel_set` | An alert channel was saved. |
| `alert.channel_delete` | An alert channel was deleted. |
| `alert.channel_test` | An alert channel was tested. |
| `monitoring.rule_add` | An alert rule was added. |
| `monitoring.mute` | A server or app was muted until a set time. |
| `monitoring.unmute` | A mute was ended early. |
| `monitoring.rule_delete` | An alert rule was deleted. |
| `monitoring.mute` | A server or app was muted until a set time. |
| `monitoring.unmute` | A mute was ended early. |
| `monitoring.rule_toggle` | An alert rule was turned on or off. |
| `webhook.add` | An outgoing webhook was added. |
| `webhook.delete` | An outgoing webhook was deleted. |
| `webhook.resend` | A webhook delivery was sent again. |
| `webhook.test` | A test delivery was queued; the history shows how it went. |
| `webhook.update` | The events or address of a webhook were changed. |
| `webhook.delivery_failed` | A webhook delivery failed. |

### Terminal, logs and security

| Action | When it is written |
|--------|--------------------|
| `terminal.reauth` | A user confirmed their identity to use the terminal. |
| `terminal.start` | A terminal session started. |
| `terminal.end` | A terminal session ended. |
| `terminal.replay` | A recording was replayed. |
| `terminal.recording_delete` | A recording was deleted. |
| `terminal.recordings_expire` | Old recordings were removed by the retention rule. |
| `logs.view` | App logs were viewed. See [log-search.md](log-search.md). |
| `logs.follow` | App logs were followed. |
| `logs.download` | App logs were downloaded. |
| `logs.search` | The logs were searched. |
| `token.create` | An API token was created. See [api.md](api.md#tokens). |
| `token.revoke` | An API token was revoked. |
| `token.denied` | A token request was refused. |
| `activity.export` | The activity CSV was downloaded. |
| `appearance.set` | The appearance settings were changed. |
| `cleanup.schedule` | The Docker cleanup schedule was changed. |
| `cleanup.run` | A Docker cleanup started. |
| `cleanup.finish` | A Docker cleanup ended. |
| `security.run` | A server security check started. |
| `security.finish` | A server security check ended. |

## Other rows

`audit.prune` is written when the retention function removes exported rows. It is described in [backups.md](backups.md#audit-export-and-retention).

## Notes

- A `start` row and a `finish` row belong together. The `finish` row carries the outcome.
- The `detail` object is free-form and differs per action. Do not build on its keys: they can change. The columns above are stable.
- Outgoing webhooks are sent for some of these rows (deploy started, deploy finished, deploy failed, backup failed). See [webhooks.md](webhooks.md).
