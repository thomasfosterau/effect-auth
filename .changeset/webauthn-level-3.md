---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-orm": minor
"@thomasfosterau/effect-auth-svelte": minor
---

WebAuthn Level 3 features for passkeys:

- `WebAuthnConfig.relatedOrigins` lets other sites use the relying party's passkeys, and `Http.make` lists them at `GET /.well-known/webauthn`.
- `WebAuthnConfig.hints` reaches the creation and request options.
- `WebAuthnConfig.prf` asks for the PRF extension and records whether a passkey supports it (`prfEnabled`).
- The browser client adds `passkeys.upgrade()` (a passkey with no prompt after a password sign-in), `passkeys.syncWithAuthenticator()` and `passkeys.capabilities()`, keeps password managers in step through the Signal API, and uses the browser's own JSON helpers when it has them.
- effect-auth-svelte adds `PasskeyUpgrade`.

A passkey sign-in naming a credential the server does not hold still answers `401` "Passkey sign-in failed", now with the code `PASSKEY_UNKNOWN`. `WebAuthnService` has a new required member, `relyingParty`, so an implementation of your own must add it. The SQL schemas gain `auth_webauthn_credential_prf` (`./sql`) and a nullable `prf_enabled` column (effect-auth-orm): run `migrate`.
