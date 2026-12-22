---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider honours the OIDC Core authentication request parameters. `prompt=login` sends the user to sign in once and then completes, where it used to loop; `max_age`, `id_token_hint`, `prompt=select_account` and `prompt=create` are supported, and `login_hint`, `acr_values` and `ui_locales` reach the login page. ID tokens carry `auth_time` and `amr`, and `acr` through the new `OidcProviderConfig.assurance`.

- **Breaking, for your own `OidcCodeStore` and `OidcTokenStore`:** persist the new optional `authentication` (`{ authTime, amr?, acr? }`) on both records, and accept the code kind `sign_in`, whose `userId` names no user (`oidc-sign-in:<digest>`), so its column can't be a foreign key. `oidcCodeStoreConformance` and `oidcTokenStoreConformance` check `authentication`. Records without it keep working; their ID tokens have no `auth_time`.
- **Breaking, if you call `OidcProviderService.authorize` yourself:** pass the session's `authentication` (`Reauthentication.authenticationOf(session)`), and handle the new `sign_in` result, a redirect like the others. `authorizeAnonymous` answers a request with nobody signed in.
- Your login page must answer `prompt=login` with a new sign-in or a re-authentication, even when the user has a session.
- `GET /oauth2/authorize` without a `client_id` or `redirect_uri` answers `400` whether or not the user is signed in, and has a default IP rate limit of 120 requests a minute.
- `JwtService` has a new `verifyIdTokenHint`.
