---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-argon2": patch
"@thomasfosterau/effect-auth-orm": patch
---

Update to effect-connect 0.18, `@thomasfosterau/argon2` 0.3 and effect-domain 0.2.1.

- **`EmailSender.layerConnect` and `SmsSender.layerConnect` check each message before they send it.** One effect-connect refuses (a quoted local part, a line break in a rendered subject, a number not in E.164 form, an empty SMS) now fails with an `AuthError` whose `cause` is the `EmailValidationError` or `SmsValidationError`, before any request. `from` is checked the same way, and is still given as plain strings.
- **Breaking, through effect-connect:** use its providers (`effect-connect-resend`, `effect-connect-twilio`) at a matching version. A provider's `EmailSendError` or `SmsSendError`, the `cause` of a failed send, says why in `reason`; its own `status`, `rateLimited` and `retryAfter` are gone. Read them with effect-connect's `Errors.statusOf` and `Errors.isRateLimited`.
- **`effect-auth-argon2` gives memory back.** An expensive hash's memory returns to the runtime after the call, and nothing derived from a password stays in it.
