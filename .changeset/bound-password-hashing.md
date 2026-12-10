---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-argon2": minor
---

Bound concurrent password hashing. `Password.withConcurrency(hasher, permits?)` runs at most `permits` of a hasher's `hash` and `verify` calls at once (an `effect/Semaphore`; the rest wait), so a burst of sign-ins, decoy verifies included, no longer holds a memory-hard KDF's memory for every attempt at once. `Password.argon2idHasherLayer` and effect-auth-argon2's `argon2HasherLayer` apply it by default, at `Password.defaultHashingConcurrency()` (the runtime's reported parallelism, 1 on Workers, else 4); their new `concurrency` option sets the bound, and `false` removes it. A bound that is not a positive integer throws `Password.HashingConcurrencyConfigError` when the layer is built.
