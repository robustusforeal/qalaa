# Sign in with an OpenID Connect provider

Staff can sign in with their company account from any OpenID Connect provider, for example Google Workspace or Microsoft Entra ID. Local accounts, passwords and two-factor sign-in keep working exactly as before. The page is `/settings/oidc` (Owner only). With nothing configured the login page has no extra button and `/login/oidc` answers 404.

## Set up

1. At the provider, create a web application (client) and register this redirect address, which the settings page also shows: `https://<panel>/login/oidc/callback`.
2. Open **Company sign-in** in the sidebar and fill in:
   - **Issuer address.** Must be `https`, a public address, and must equal the `issuer` in the provider's `/.well-known/openid-configuration`. It is matched exactly as entered, including any trailing slash, against both that document and the token's `iss`.
   - **Client ID** and **Client secret.** The secret is sealed with the panel key (AES-256-GCM) and is never shown again. Leave the field empty on a later save to keep it. At the token endpoint the client authenticates with HTTP Basic, unless the provider's discovery lists `client_secret_post` and does not list `client_secret_basic` (other methods are ignored).
   - **Scopes.** Default `openid email profile`; `openid` is required; at most 20 scopes and at most 200 characters in total. Add the scope your provider needs to release groups, if you map groups.
   - **Groups claim.** Name of the claim that lists the user's groups (default `groups`).
   - **Allowed email domains.** One per line, `corp.example:on` or `corp.example:off` (off when omitted). A domain that is not listed cannot sign in at all. `on` is auto-join: an unknown user of that domain is created at the first sign-in.
   - **Default role** for created users (`admin` or `viewer`) and an optional **group to role** list, one `group=role` per line. The best role among the user's groups wins (admin over viewer); no match gives the default. **Keep roles in step with groups** (off by default) applies the same rule to existing users at every company sign-in: a changed role ends their other sessions and is audited (`user.role_change`), and their API tokens never exceed the new role. It does nothing without a group rule, never touches the Owner, and a sign-in whose token carries no groups gets the default role. A role changed by hand is overwritten at the next company sign-in.
3. Switch it on. The login page now shows **Sign in with company account**.

To let an existing local user sign in this way, the Owner sets that user's email on the Users page. The email links the two accounts; an address belongs to one user only.

## What happens at sign-in

Authorization code flow with PKCE (S256), `state` and `nonce`.

1. `GET /login/oidc` fetches the discovery document, makes a fresh state, nonce and PKCE verifier, and redirects to the provider. They are kept in one cookie, `qalaa_oidc`: sealed with the panel key, `HttpOnly`, `SameSite=Lax` (the return from the provider is a cross-site navigation), scoped to `/login/oidc`, valid ten minutes, and deleted at the callback.
2. `GET /login/oidc/callback` checks that the cookie is intact, unexpired and that its state equals the returned one, exchanges the code (with the verifier) for tokens, fetches the key set and verifies the ID token:
   - signature with the provider's key; **only RS256 and ES256** are accepted, so `none`, HS256 and every other algorithm are refused before any key is read; RSA keys must be 2048 bits or more;
   - `iss` equals the issuer, `aud` contains the client ID (with several audiences `azp` must be the client ID), `exp` not passed and `nbf`/`iat` not in the future, with 60 seconds of clock skew;
   - `nonce` equals the one sent;
   - `email` present and `email_verified` true.
3. The user is chosen:
   1. A user with that email exists: sign them in.
   2. No such user and auto-join is on for the email's domain: create the user with the mapped or default role.
   3. Otherwise refuse with a generic message.

The signature primitives are `ring`'s; nothing is hand written.

## Rules that never bend

- **An Owner is never created, promoted or signed in through OIDC.** Roles from the provider are only `admin` or `viewer` (the settings and the database refuse `owner`), and an email that belongs to the Owner account is refused. Owners stay local accounts, so a local Owner always remains.
- **Created users have no password.** Their stored hash can never match, and the provider is their only way in.
- **Same session as a local login.** The session is created by the same code, so idle and absolute timeouts, the sessions page, ending sessions, role changes and app limits apply unchanged. The provider's own sign-in (including its multi-factor policy) stands in for the panel's second factor, so the session is fully signed in at once. Local users still need their password and second factor.
- **Outgoing requests** (discovery, keys, token) use the same guard as alert webhooks: `https` only, the name is resolved and every address must be public, the connection goes to those addresses, no redirects, no proxy, a 10 second deadline and a size limit. A provider on a private address is therefore not supported.
- **Rate limit.** The callback shares the per-address budget of the local login and has its own failure budget; starting a login is counted per address too. A success gives its slots back.
- **Subject link.** The first company sign-in stores the issuer and the provider's `sub` on the account. A later sign-in with the same email and another `sub` is refused (`subject_mismatch`), so an address handed to a new person does not open the old account. If the new person should get it, or the provider changed its subjects, the Owner saves the account's email again on the Users page (audited as `user.email_set`), and the next sign-in links afresh. After you change the issuer, each account links again on its next sign-in; old subjects are never compared.
- **Audit.** Every success (`login.success`, `method: oidc`) and failure (`login.failure` with a fixed `reason`, such as `state_mismatch`, `token_signature`, `email_unverified`, `domain_not_allowed`, `unknown_user`, `owner_is_local_only`, `user_disabled`, `subject_mismatch`) is written, plus `user.oidc_create`, `oidc.settings_set` and `user.email_set`. Tokens, codes and the client secret are never written. The visitor always sees the same message.

## Not included

- Single logout or back-channel logout; the provider's session is not touched when a panel session ends.
- Changing a role between sign-ins: a user removed from a group keeps the old role until they sign in again with role synchronization on and a group rule set; otherwise the Owner changes the role on the Users page. Disable the account to cut access at once.
- Refresh tokens and the access token: only the ID token is used.
- A provider that sits on a private address.

## Undo

Switch it off on the settings page. To remove it entirely, see the note at the top of `crates/qalaa-core/migrations/0035_oidc.sql`.
