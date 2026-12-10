---
"@thomasfosterau/effect-auth": minor
---

Spend the last four single-use artifacts atomically. `ChallengeStore`, `EmailOtpStore`, `PhoneOtpStore` and `OtpSecondFactorStore` gain a required `consume` (an atomic get-and-delete), and the services spend through it, so of concurrent requests presenting one passkey assertion, OTP code, second-factor code or One Tap credential only one succeeds. A WebAuthn challenge is now spent before its response is verified, so a failed verification cannot be retried with it.

`CredentialStore` gains a required `recordAuthentication`, a compare-and-set on the signature counter (`counterAdvances`; `applyCredentialUse` is the contract as a pure function); passkey sign-ins no longer write through `update`.

`GoogleOneTapNonceStore` is now `create` and `consume`, keyed on the nonce's SHA-256 digest rather than the raw nonce; `get` and `delete` are gone. Nonces issued before the upgrade are refused once.

`Testing` adds `otpSecondFactorStoreConformance` and `googleOneTapNonceStoreConformance`, and the challenge, email OTP and phone OTP suites gain concurrent-redemption cases.
