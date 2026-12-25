# Sessions

Signed-in users can see and end their own browser sessions at `/settings/sessions` (every role, full sessions only).

- **List.** Started, last seen, the address and browser (`User-Agent`, at most 200 characters) seen at sign-in, and a marker on the session in use. Both are removed with the session. Only the caller's own, still valid, fully signed-in sessions appear.
- **End one / end all others.** Both are POST forms with the session CSRF token, like every other form. Ending the current session is done with log out.
- **Handles.** Session ids are stored only as hashes. A row is named by a 16 character reference: the first 8 bytes of SHA-256 over a fixed label and the stored hash. It names a row and cannot be turned into the cookie value, which the hash already hides.
- **Isolation.** Every query filters by the caller's user id. A handle that is unknown, malformed, belongs to another user or is the current session gives the same 404 as a missing page, so nothing leaks.
- **Audit.** `session.revoke` (resource `session:<handle>`) and `session.revoke_others` (with the count) are written to the activity log.
