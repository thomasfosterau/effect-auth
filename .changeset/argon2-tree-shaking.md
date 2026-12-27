---
"@thomasfosterau/effect-auth-argon2": patch
---

Bundlers can drop the parts of effect-auth the Argon2id hasher doesn't use. Importing it no longer pulls in password reset, WebAuthn and the OIDC provider, which is about 300 kB less minified code for a Worker to load at startup.
