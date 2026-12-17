---
"@thomasfosterau/effect-auth": minor
---

Depend on `@thomasfosterau/effect-connect` ^0.8.0, which quotes recipient display names and rejects control characters in them. effect-auth puts no user-supplied name in an email, so sign-up, verification and reset mail are unaffected; a `ConnectEmailSenderConfig.from.name` containing a line break or other control character now fails with `EmailValidationError`.
