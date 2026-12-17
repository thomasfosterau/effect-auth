---
"@thomasfosterau/effect-auth": minor
---

Depend on effect-connect `^0.10.0`. That release refuses line breaks in email subjects and custom headers, ignores `RESEND_BASE_URL` / `TWILIO_BASE_URL`, and reports a no-op transport's drop as `dropped: true`. An app that provides its own effect-connect provider layer must move to 0.10 too, so both share one `EmailService`.
