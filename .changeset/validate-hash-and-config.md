---
"@thomasfosterau/effect-auth": minor
---

Harden stored-hash parsing and configuration validation.

- PBKDF2 `verify` refuses, before running the KDF, a stored digest outside 16 to 64 bytes, a salt outside 8 to 64 bytes and a stored hash longer than 512 characters; `needsRehash` reports such hashes. A substituted KDF that answers a key shorter than the stored digest no longer verifies.
- Every lifetime option (`expiresIn`, `maxAge`, `pendingExpiresIn`, `invitationExpiresIn`, the OIDC provider's token lifetimes, the SSO and One Tap TTLs, `reauthenticationMaxAge`, `defaultExpiresIn`, `defaultBanExpiresIn`, …) is checked when its layer is built: a value that is not a finite, positive number of milliseconds (`NaN` from an unset `Number(env)`, `0`, a negative number) makes the build die with the new `Errors.LifetimeConfigError` naming the option. The session cache's `maxAge` may be `0`. A per-token `OneTimeTokenService.generate` `expiresIn` is checked too. Configurations that relied on a zero or negative lifetime must change.
- `RootSecret` refuses a secret shorter than 32 bytes once surrounding whitespace is trimmed, or with fewer than eight distinct characters. `TrustedDeviceConfig.secret` gets the same minimum: a weaker one makes the layer build die with `TrustedDevice.TrustedDeviceConfigError`.
- `RootSecret.layer(secret, { allowLegacyPlaintext: false })` (and `Cipher.secretSealer`'s option of the same name) refuses a stored TOTP secret, OAuth token or JWT private key that is neither sealed nor the override secret's legacy ciphertext, instead of reading it as plaintext. The default stays `true`, so existing deployments with unsealed rows keep working.
