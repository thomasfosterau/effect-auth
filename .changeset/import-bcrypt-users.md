---
"@thomasfosterau/effect-auth": minor
---

Add `./bcrypt`: `bcryptHashers` verifies `$2a$`, `$2b$` and `$2y$` hashes imported from an older system. List them in a `MultiAlgorithmVerifier` beside your hasher, and each user's next sign-in replaces their bcrypt hash. It needs the optional peer `@thomasfosterau/bcrypt`. The [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/bcrypt-migration.md) has the steps.
