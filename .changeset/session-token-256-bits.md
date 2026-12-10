---
"@thomasfosterau/effect-auth": patch
---

Session tokens are now 256 random bits, base64url-encoded (43 characters), instead of 160 bits in hex. Sessions issued before the change keep validating, since lookup is by the token's SHA-256 digest.
