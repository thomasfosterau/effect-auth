---
"@thomasfosterau/effect-auth": minor
---

Email verification links now expire after one hour by default instead of 24 (`EmailVerificationConfig.expiresIn`; set `24 * 60 * 60 * 1000` to keep the old lifetime). `AuthLifecycleService` can verify with a one-time code instead of a link: `AuthLifecycleService.layer({ verification: "code" })` sends an `EmailOtpService` code (purpose `"email-verification"`) at sign-up and on the sign-in resend, and the new `verifyEmailCode({ email, code, requesterId? })` redeems it, bound to the requesting session's user when `requesterId` is given. `POST /email-verifications/redemptions` accepts `{ email, code }` beside `{ token }`, and the client's `verifyEmail` takes either. `AuthLifecycleService` now resolves `EmailVerificationService` and `EmailOtpService` optionally and dies with `AuthLifecycleConfigError` when its mode's service is missing; a custom implementation of the service must add `verifyEmailCode`.
