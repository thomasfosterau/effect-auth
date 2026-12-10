---
"@thomasfosterau/effect-auth": minor
---

Rotate `AUTH_SECRET` and the JWT signing key without downtime.

`RootSecret.layer(secret, { previous })` and `AUTH_SECRET_PREVIOUS` (newest first, comma-separated) list the secrets the current one replaced. Everything is still sealed, signed and peppered under the current secret; TOTP secrets, OAuth provider tokens, SSO client secrets and JWT private keys sealed under a previous one keep opening, and OTPs and backup codes peppered under one keep matching, until it is dropped from the list. `RootSecret` gains an optional `previousKeys`, `Cipher.secretSealer` an optional `previousKeys`, and `RootSecret` exports `pepperCandidates` and `pepperMatcher`.

`JwtService.rotateKey` stores a new signing key and retires the active one. `JwtKeyPair` gains an optional `retiredAt`, and `JwtKeyStore` a required `retire(id, retiredAt)`; `getActive` answers the newest key that is not retired. A retired key verifies, and stays in the JWKS, until `retiredAt` plus `expiresIn` and the clock-skew leeway, then leaves both. `Testing.memoryJwtKeyStore` implements it.
