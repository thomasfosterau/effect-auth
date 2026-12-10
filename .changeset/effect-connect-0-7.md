---
"@thomasfosterau/effect-auth": minor
---

Depend on `@thomasfosterau/effect-connect` `^0.7.0` (was `^0.6.0`), and admit effect-jsonapi 0.25 to 0.28 in the optional peer range (`^0.24.0 || … || ^0.28.0`).

Migration: an app that provides effect-connect's `EmailService` or `SmsService` to effect-auth moves to effect-connect 0.7 too, so both share one copy of the service tags.
