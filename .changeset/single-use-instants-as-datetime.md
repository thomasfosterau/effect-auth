---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": patch
---

The single-use token and challenge records now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`, so `TestClock` drives them.

Breaking: these fields change type from `number` to `DateTime.Utc`.

- `createdAt` / `expiresAt` on `MagicLinkToken`, `PasswordResetToken`, `EmailVerification`, `OneTimeTokenRecord`, `AccountToken`, `EmailOtpRecord`, `PhoneOtpRecord`, `OtpSecondFactorRecord`, `PendingMultiFactor`, `OAuthState` and `TrustedDeviceRecord`.
- `expiresAt` on `WebAuthnChallenge`, the registration and authentication challenges, `MultiFactorChallenge`, `SecondFactorChallenge`, `GoogleOneTapNonceEntry` (and `GoogleOneTapNonceStore.create`'s second argument), and the results of `EmailVerificationService.createVerification` / `resendVerification`, `AccountManagementService`'s requests and `TrustedDeviceService.issue`.
- `OtpFailures.lastFailureAt`, and the `at` of the OTP stores' `recordFailure`.

A store implemented outside this package converts at its boundary (`DateTime.makeUnsafe(millis)` in, `DateTime.toEpochMillis` out). What is stored does not change: `./sql` columns and `KeyValueStore` records keep epoch milliseconds, and the wire formats keep their numbers. Sessions, users and the credential records (API keys, passkeys, OAuth accounts, the multi-factor enrolment) are unchanged here.
