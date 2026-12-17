---
"@thomasfosterau/effect-auth": patch
---

Sessions and requests:

- A new session's `expiresAt` now starts at the idle deadline (capped by `activePeriod`), not at `activePeriod`, so a session never used again expires after `idlePeriod`.
- `SessionService.layer` refuses an `updateAge` that is not shorter than `idlePeriod` (`SessionConfigError`), since such a throttle would let an active session idle out.
- The `RateLimiter` refusal that starts a block now names the block's end in `retryAfter`.
- An OAuth token refresh whose response states no `expires_in` clears the replaced token's `expiresAt` instead of keeping it.
- Verifying a JWS with a JWK reuses the imported key for the same key and algorithm.
- The session cookie cache imports its HMAC and AES-GCM keys once per secret.
- `AuthMiddleware`'s `bearer` fallback no longer validates a token the `conduit_session` path already refused.
- `./sql`'s RBAC entity resolver reads every user's roles in batched `IN` queries rather than one query per user, and `UserStore.get` no longer selects the password hash.
