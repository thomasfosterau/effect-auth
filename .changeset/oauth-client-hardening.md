---
"@thomasfosterau/effect-auth": minor
---

**Breaking:** OAuth client hardening.

- `verifyIdToken` requires `issuer` (a string or a list) and `audience`; it refuses a future `nbf`, a token for several audiences that does not name the client as `azp`, and an `azp` naming another client.
- `profile()` drops the raw `email` and `email_verified` and sets them only from its mapped fields, so a raw `email_verified` no longer reaches auto-linking. `DropboxProvider` and `SlackProvider` now read their own `email_verified`.
- `SlackProvider` keys an account on `<team_id>:<sub>` (a Slack user id is unique only within its workspace). Slack accounts linked before this have the old id and will not match: users sign in again and are matched by verified email as for a new link.
- `discoverOAuthEndpoints` requires the document's `issuer` to equal the URL it was fetched from and every endpoint to be `https:`.
- `generateAuthorizationUrl` no longer returns `codeVerifier`; the callback derives it from the state again.
- A provider name such as `constructor` is "provider not found", not a defect.
- The `encryptTokens` doc now says what the code does: tokens are always sealed, by default under the root secret.
