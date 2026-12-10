---
"@thomasfosterau/effect-auth": minor
---

Changing a credential or the address of record now evicts the old holder completely. A password change or reset revokes the user's API keys, the OIDC provider's tokens and consents and every pending grant (password-reset links, email-change and deletion tokens, unexchanged OIDC codes, device-grant requests, one-time tokens), whatever `revokeOtherSessions` says. Setting a first password, confirming an email change and disabling multi-factor revoke the pending grants, and a confirmed email change also revokes the trusted devices. `POST /api-keys` now needs a session signed in within the last five minutes (`403 REAUTHENTICATION_REQUIRED`), except a device session whose grant carries `API_KEY_CREATE_SCOPE`.
