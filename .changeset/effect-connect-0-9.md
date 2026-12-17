---
"@thomasfosterau/effect-auth": minor
---

Depend on `@thomasfosterau/effect-connect` ^0.9.0. Its `EmailAddress` is stricter: it rejects quoted local parts, domain literals such as `a@[192.0.2.1]`, whitespace and the address-list specials. effect-auth's own sign-up checks already refuse most of these, but an address that passes them and fails effect-connect's schema now fails to send with `EmailValidationError` instead of being sent.
