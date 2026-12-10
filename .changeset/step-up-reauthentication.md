---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-svelte": minor
---

Add step-up re-authentication. Every sign-in now records its method in the session's `authenticationMethods` attribute, and the new `ReauthenticationService.reauthenticate` (`POST /reauthentications`, `client.reauthenticate`) lets a signed-in user prove who they are again with a password, a TOTP code, an emailed sign-in code or (service-level) a passkey, stamping `authenticatedAt` on the session. `Reauthentication.isRecent`, `requireRecent` and `guardRecentSession` read that proof, five minutes by default (`ReauthenticationMaxAge`).

Passkey registration and removal, API-key creation, OAuth account linking and unlinking, and signing out other sessions (`DELETE /sessions/:id` of another session, `DELETE /sessions?filter[current]=false`) now need a session that proved its holder within that window, else `ReauthenticationRequiredError` (`403 REAUTHENTICATION_REQUIRED`). The existing recent-sign-in checks (`POST /api-keys`, `DELETE /identifiers/:id`, a passwordless email change or password set) accept a re-authentication too. `AuthClientError` carries the server's `code`, and `isReauthenticationRequired(error)` recognises the refusal. The Svelte package adds `ReauthenticateForm`.
