---
"@thomasfosterau/effect-auth": minor
---

Identity verification (KYC): send a user to a vendor that checks their identity document, and gate operations on the outcome.

- **`./IdentityVerification`** (`Auth.IdentityVerification`): `IdentityVerificationService` starts or resumes a verification, handles the vendor's webhook, and reads or erases the verified person at the vendor. `requireVerified` and `isVerified` are the guards, with an optional `maxAge`.
- **Vendors**: `stripeIdentity` and `persona`. `IdentityVerificationProvider` is the seam for another, and `verifyWebhookSignature` the webhook check both use.
- The state is two user attributes, `identityVerification` and `identityVerified`, and no personal data. A sign-up and `UserService.updateUserAttributes` now refuse both keys, as they do the ban keys, so an application that already uses either name for its own attribute must rename it. The HTTP tier hides `identityVerification` from clients.

The [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/identity-verification.md) covers the webhook route and each vendor's setup.
