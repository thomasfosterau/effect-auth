---
"@thomasfosterau/effect-auth": minor
---

Add `SessionStore.SessionUserReader`, an optional joined read of a session and its user, and `./sql`'s `SessionUserReaderLayer`: provided, `validateSession` reads both in one statement instead of two. It is not in any default layer, since a join bypasses an overridden `UserStore`.

Add the optional `RateLimitStore.incrementUnlessBlocked`, which counts an attempt and reads the key's block in one store call; `RateLimiter.consumeToken` uses it when present. `./sql`'s store and the memory store implement it.
