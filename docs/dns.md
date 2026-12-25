# DNS records

The panel can create the DNS record of a domain at Cloudflare when you add the domain, and delete it when you remove the domain. Both are optional. Without a saved token nothing changes: you create records by hand, as in [domains.md](domains.md). Cloudflare is the only provider supported.

## The token

Only the Owner can save, remove or check the token (**DNS records** in the sidebar, `/settings/dns`).

In the Cloudflare dashboard, create a custom API token with these permissions, limited to the zones you want the panel to touch:

| Permission | Why |
|------------|-----|
| Zone, DNS, Edit | Create, replace and delete records. |
| Zone, Zone, Read | Find the zone of a domain and list the zones on the settings page. |

It needs nothing else. Do not use the Global API Key. The token is sealed with the panel key (`QALAA_SECRET_KEY`), is covered by key rotation, and is never shown, logged or audited. **Show the zones this token can see** checks it.

The panel connects only to `api.cloudflare.com` over HTTPS (see [ports.md](ports.md)).

## Adding a domain

With a token saved, the form **Add a domain** has the box **Create the DNS record at Cloudflare**, off by default. It is offered to the Owner and Admin, but not to a user limited to some apps, because a zone is shared by every app.

- The zone is the one with the longest name that the domain ends with, on whole labels (`evil-example.com` is not inside `example.com`).
- A server stored as a public IP address gets an `A` or `AAAA` record. A server stored by host name gets a `CNAME` to that name. A private address is refused.
- The record is created unproxied, so the certificate challenge reaches your server.
- If the name already has a record with the same value, nothing is changed.
- If it has one `A`, `AAAA` or `CNAME` record with another value, nothing is changed until you confirm on the page that shows it. If the record changed in the meantime, the confirmation is refused.
- If it has more than one such record, the panel changes none of them.

A failure at Cloudflare never stops the domain from being added. The page says what failed.

A new record can take a few minutes to be visible. Then press **Check DNS**.

## Removing a domain

The box **Also delete the DNS record the panel created** appears only for records the panel created itself. The record is deleted only if it still has the value the panel wrote. A failure never stops the domain from being removed.

## Limits

- Deleting an app, moving it to another server or changing the address of a server does not change any DNS record.
- A record the panel replaced after your confirmation, or one that already existed, is never offered for deletion.
