---
"@thomasfosterau/effect-auth": minor
---

Sign in with FedCM, the browser's own prompt, on both sides ([guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/fedcm.md)).

- **As the site:** `FedCm.FedCmService` signs users in with any FedCM identity provider (`FedCm.google` is a preset), over `POST /fedcm-sign-ins` and a `fedcm` credential on `POST /sessions`. In the browser, `client.fedCm.signIn()` runs the prompt and falls back to the provider's redirect without FedCM.
- **As the identity provider:** `OidcProviderConfig.fedCm` serves `/.well-known/web-identity` and the `/fedcm/*` endpoints, and sign-in and sign-out answer `Set-Login`, which the client passes on to the browser. It needs an `OidcConsentStore` with the new optional `listByUserId`, and consents may carry `claims`: persist both in your own store.
- `GoogleOneTapService` runs on the same code with its API unchanged, except that a fault in the nonce store is now an `AuthError` (a `500`) instead of a `GoogleOneTapError` with `ONE_TAP_TOKEN_INVALID`.
- `"fedcm"` joins `SignInMethod`, so an exhaustive match over it needs a case.
