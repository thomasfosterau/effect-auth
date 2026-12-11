---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": patch
---

API keys, OAuth account links, multi-factor enrolments, passkeys and JWT signing keys now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`.

Breaking: these fields and arguments change type from `number` to `DateTime.Utc`.

- `ApiKey.createdAt` / `updatedAt` / `expiresAt` / `lastUsedAt` / `lastRefillAt`; `ApiKeyUpdate.expiresAt` / `lastRefillAt`; `ApiKeyUse.usedAt` and its `refill.from` / `refill.to`.
- `OAuthAccount.createdAt` / `updatedAt` / `expiresAt`.
- `MultiFactorRecord.createdAt` and `WebAuthnCredential.createdAt`.
- `JwtKeyPair.createdAt` / `retiredAt`, `GeneratedJwtKeyPair.createdAt`, the `retiredAt` that `JwtKeyStore.retire` takes, `JwtSignResult.expiresAt`, and `Signer.SignerKey.retiredAt`.

A store or signer implemented outside this package converts at its boundary (`DateTime.makeUnsafe(ms)` in, `DateTime.toEpochMillis` out). Stored data and wire formats are unchanged: `./sql` and the drizzle stores keep their columns, and the `api-keys`, `passkeys` and `tokens` resources keep epoch milliseconds. `PATCH /api-keys/:id` now refuses an `expiresAt` outside the range of a date with `400`.
