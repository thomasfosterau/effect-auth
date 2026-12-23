---
"@thomasfosterau/effect-auth": minor
---

Wallet credentials: verify a mobile driving licence (ISO 18013-5 mdoc) or an SD-JWT VC that a user presents from their wallet, through the browser's Digital Credentials API over OpenID4VP or ISO 18013-7.

- **`./DigitalCredentials`** (`Auth.DigitalCredentials`): `DigitalCredentialVerifier` asks for the claims a named policy lists and verifies the answer against a trust list you configure. `mdoc` and `sdJwtVc` are the two formats; `CredentialFormat` is the seam for another.
- **`WalletSignInService`** links a credential to an account, signs in with it (behind the second-factor gate) and takes it as step-up evidence. It stores a keyed digest of the credential's subject and no claim.
- **HTTP**: `POST /digital-credential-requests`, `GET` and `POST /digital-credential-links`, `DELETE /digital-credential-links/:id`, and a `digital-credential` credential for `POST /sessions` and `POST /reauthentications`. All answer `404` until the service is provided.
- **Client**: `client.digitalCredentials` (`isSupported`, `signIn`, `link`, `reauthenticate`, `list`, `delete`).

The [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/digital-credentials.md) covers setting up a trust list.
