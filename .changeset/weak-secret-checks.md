---
"@thomasfosterau/effect-auth": minor
---

The session cookie cache's secret now follows the `AUTH_SECRET` rule (at least 32 bytes once trimmed and at least eight distinct characters), so a secret of one repeated character no longer starts. A per-feature override secret (`{ secret }` for OAuth tokens, TOTP secrets or JWT private keys, or `JWT_ENCRYPT_PRIVATE_KEY_SECRET`) that fails the same rule logs a warning at startup; it is not refused, since rows already sealed under it could not be read otherwise.
