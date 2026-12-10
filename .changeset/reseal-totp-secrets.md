---
"@thomasfosterau/effect-auth": minor
---

Move TOTP secrets to the current `AUTH_SECRET` after a rotation. A successful TOTP sign-in whose secret opened under a previous secret (or in an older format) reseals it under the current one, so the previous secret can be dropped once every active user has signed in. `Cipher.SecretSealer` gains an optional `openWithStatus` (`secretSealer` implements it), and `MultiFactorStore` a required `resealSecret(userId, expected, secret)`, a compare-and-set on the stored secret of a verified enrolment; `./sql` and `Testing.memoryMultiFactorStore` implement it and `multiFactorStoreConformance` pins it.
