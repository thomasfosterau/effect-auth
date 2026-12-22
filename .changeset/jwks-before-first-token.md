---
"@thomasfosterau/effect-auth": patch
---

`JwtService.getJwks` makes the first signing key when there is none yet, where it answered an empty key set until the first token was signed. A verifier that cached that empty set could not verify the first tokens.
