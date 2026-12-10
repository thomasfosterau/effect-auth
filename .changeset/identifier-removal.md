---
"@thomasfosterau/effect-auth": minor
---

`DELETE /identifiers/:id` needs a session signed in within five minutes, tells the removed address or number (purpose `identifier-removed`, through the `EmailSender` or `SmsSender` in context), and no longer lets two concurrent removals leave an account with no identifier. The first proof of an email address now also removes the account's verified phone numbers. Phone numbers are E.164 by default: the new `Normalize.normalizePhoneNumber`, the default for `PhoneOtpConfig` and `AdminConfig`, refuses any other spelling (`InvalidInputError` from `PhoneOtpService`, `400` over HTTP).
