---
"@thomasfosterau/effect-auth": minor
---

Pepper password hashes, opt-in. `Password.pepperedHasher(inner)` and `Password.pepperedHasherLayer(inner)` wrap any `PasswordHasher` so it hashes an HMAC-SHA256 of the password under a key derived from the root secret (the new `password-pepper` purpose), and store `$pepper-v1$<key id>$<inner hash>`. A hash without the prefix still verifies through the inner hasher and is peppered on the next sign-in; a hash peppered under a secret in `AUTH_SECRET_PREVIOUS` verifies and is re-peppered under the current one. `RootSecret` exports `passwordPepperKeys`.
