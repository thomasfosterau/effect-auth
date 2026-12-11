---
"@thomasfosterau/effect-auth": patch
---

`Cipher.aes256GcmOpen`, `aes256GcmCipher` and `secretSealer` now open a sealed empty string, which they used to refuse as malformed.
