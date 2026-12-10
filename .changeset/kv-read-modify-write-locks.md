---
"@thomasfosterau/effect-auth": patch
---

The `KeyValueStore` stores now serialize their read-modify-writes within one process: `RateLimitStoreKV.increment`, `EmailOtpStoreKV.recordFailure`, the `IdentifierStoreKV` claim (`create`, `replace`) and the per-user indexes behind `deleteByUserId` / `deleteByEmail` each run under a lock shared by every store built over the same `KeyValueStore`. Concurrent requests in one process are all counted, only one of several concurrent claims of an identifier wins, and a token created alongside a revocation no longer survives it. Across processes these stores stay single-process only.

`rateLimiterPersistenceLayer` now stores a key's window under `window:<key>` and its block under `blocked:<key>`, so no application key can name another key's block. Windows and blocks counted before the upgrade start afresh.
