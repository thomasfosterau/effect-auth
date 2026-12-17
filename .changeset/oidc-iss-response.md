---
"@thomasfosterau/effect-auth": minor
---

OIDC provider: every authorization response, success or error, carries the issuer as `iss` (RFC 9207), and the discovery documents advertise `authorization_response_iss_parameter_supported: true`. `OidcProviderService` gains an `issuer` member.
