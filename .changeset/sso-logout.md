---
"@thomasfosterau/effect-auth": minor
---

An SSO identity provider can now sign its users out here: SAML 2.0 Single Logout and OIDC Back-Channel Logout, for the sessions a connection started. Providing an `SsoSession.SsoSessionStore` turns them on; the [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/saml.md#single-logout) has the setup.

- `GET` and `POST /sso/saml/slo/:providerId` take a signed `LogoutRequest`, end the session its `SessionIndex` names (or all of the user's from that connection) and answer a signed `LogoutResponse`. It needs `SsoConfig.samlSigning` and the connection's new `sloUrl` and `spSloUrl`, which the SP metadata then advertises.
- `POST /sso/oidc/backchannel-logout/:providerId` takes a Logout Token, by `sid` or `sub`. It needs an `OidcJwtReplayStore`.
- `SsoService.samlLogout(session)` ends a session here and answers the URL that signs the user out at the SAML IdP. `Http.make`'s `sso.logoutRedirectTo` is where the browser lands afterwards.
- New hook `afterSsoLogout`, which `AuditPlugin` records with the connection's id, and new codes `SSO_LOGOUT_INVALID` and `SSO_LOGOUT_REPLAYED`. `Testing.ssoSessionStoreConformance` checks an `SsoSessionStore`.
- Setting `SsoConfig.samlSigning` also signs every `AuthnRequest`.
- Provide the `SsoSessionStore` to `MultiFactorService` and `OtpSecondFactorService` too, or a sign-in finished with a second factor can't be ended by the IdP.
- **Breaking, if you implement `SamlVerifier` yourself:** add `verifyLogoutRequest`, `buildLogoutRequest` and `buildLogoutResponse`. **If you implement `SsoService` yourself:** add `samlLogoutRequest`, `samlLogout` and `oidcBackchannelLogout`.
- **If you implement `SsoProviderStore`:** persist a SAML connection's `sloUrl` and `spSloUrl`. **If you implement `SamlReplayStore`:** accept the new kind `logout-request`.
