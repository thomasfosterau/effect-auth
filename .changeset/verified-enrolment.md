---
"@thomasfosterau/effect-auth": minor
---

An account enrols a credential only once it holds a verified identifier. `ApiKeyService.create`, `WebAuthnService.generateRegistrationChallenge`, `MultiFactorService.enable` and `OAuthService.linkAccount` fail with the new `UnverifiedAccountError` (code `ACCOUNT_NOT_VERIFIED`) for an account with no verified email, phone or username, and `POST /api-keys` and `POST /multi-factor-enrollments` answer `403`. This closes the pre-account-hijack class: someone who signs up with another person's address can no longer attach an API key, passkey, second factor or OAuth link before the owner proves the address. Apps without an `IdentifierStore` are unaffected.

Breaking: with the default `requireEmailVerification: false`, a user who has not verified their email yet can no longer add these credentials. Ask them to verify first.
