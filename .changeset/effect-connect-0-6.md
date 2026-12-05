---
"@thomasfosterau/effect-auth": minor
---

Move to `@thomasfosterau/effect-connect` 0.6. `EmailSender.layerConnect` and `SmsSender.layerConnect` now require 0.6's `EmailService` and `SmsService`, so they compose with the 0.6 providers (`@thomasfosterau/effect-connect-resend` 0.6, …). An application on effect-connect 0.5 moves to 0.6 with this release.
