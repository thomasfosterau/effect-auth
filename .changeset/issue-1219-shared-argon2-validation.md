---
"@thomasfosterau/effect-auth": patch
"@thomasfosterau/effect-auth-argon2": patch
---

Share Argon2 cost profiles, verify limits, configuration checks, input guards and PHC header decoding between the core and WebAssembly hashers. Preserve legacy argon2i/argon2d verification and the workerd memory ceiling, and enforce the shared stored-hash bounds before either KDF runs.
