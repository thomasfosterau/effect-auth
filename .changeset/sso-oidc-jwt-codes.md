---
"@thomasfosterau/effect-auth": minor
---

`SsoError`, `OidcProviderError` and `JwtError` carry a code per failure (`SSO_STATE_INVALID`, `SSO_ASSERTION_REPLAYED`, `OIDC_CLIENT_NOT_FOUND`, `JWT_EXPIRED`, …) in place of the catch-all `SSO_ERROR`, `OIDC_PROVIDER_ERROR` and `JWT_ERROR`, which stay in `ErrorCode` but are no longer raised. The HTTP tier resolves the SSO and OIDC refusals through `Messages`, passing the error's own text as the `detail` parameter.

Breaking: constructing one of these errors now takes a `code`, and a client matching the old codes must match the new ones. A state store that fails during an SSO callback, or a provider store that answers with the wrong record, is an `AuthError` (a logged `500`) instead of an `SsoError`.
