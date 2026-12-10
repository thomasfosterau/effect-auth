---
"@thomasfosterau/effect-auth": minor
---

One-time codes are 8 characters by default, and sign-in codes can be bound to their requester:

- `EmailOtpConfig.otpLength` and `PhoneOtpConfig.otpLength` default to 8 (was 6). Email `"sign-in"` and `"forget-password"` codes are drawn from a base32 alphabet without `I`, `O`, `0` and `1` (40 bits); `"email-verification"` and phone codes stay digits. The new `alphabet` option (`"digits"` or `"base32"`) picks one for every purpose. Verification ignores case, spaces and hyphens. Update email and SMS templates and any input that accepted only six digits.
- `requesterBinding` (off by default) binds each email `"sign-in"` / `"forget-password"` code and each phone `sign-in` code to the request that asked for it: `send` now answers `{ attemptId: Option<string> }` (was `void`), and the code redeems only beside it (`signIn`'s `attemptId` option, and `EmailOtpService.check`'s new `options.attemptId`; `ReauthenticationProof`'s email-otp proof carries it too). The HTTP tier keeps it in an `HttpOnly` cookie (`<session cookie>_otp_email`, `_otp_phone`) set by `POST /otp-challenges` and read by `POST /sessions` and `POST /reauthentications`.
- `otpChallengesGroupLayer` is now a function taking the cookie config, like the other group layers: call `otpChallengesGroupLayer(config, multiSession)`.
- A custom `EmailOtpService` or `PhoneOtpService` implementation returns `{ attemptId: Option.none() }` from `send`.
