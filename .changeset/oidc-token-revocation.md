---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider now serves RFC 7009 token revocation. `OidcProviderService.revoke` ends an access or refresh token the authenticated client holds, and its whole grant family with it, and `POST /oauth2/revoke` exposes it in the RFC tier (form-encoded or JSON, client credentials in the body or a Basic header, `200` with an empty body). An unknown token, or one issued to another client, answers the same `200` and revokes nothing. Both metadata documents advertise `revocation_endpoint` and `revocation_endpoint_auth_methods_supported`. The endpoint is `no-store`, exempt from the Origin gate like the token endpoint, and limited by a default rule of 60 requests a minute per address.
