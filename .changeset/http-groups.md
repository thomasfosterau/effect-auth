---
"@thomasfosterau/effect-auth": minor
---

**Breaking:** the HTTP tier resolves its cookie settings once. Every exported `*GroupLayer` is now a layer value that reads the new `HttpCookieConfig` service, where most were functions of `(cookie, multiSession)`, and `groupLayers` takes one options object.

- `Http.groupLayers(cookie, multiSession, signUpAttributes, sso, publicDocumentCacheControl)` becomes `Http.groupLayers({ cookie, multiSession, signUpAttributes, sso, publicDocumentCacheControl })`.
- `Http.sessionsGroupLayer(cookie, multiSession)` becomes `Http.sessionsGroupLayer`, with `Http.HttpCookieConfig.layer(cookie, multiSession)` provided once to every group you mount.
- `usersGroupLayer` reads the `SignUpAttributes` reference, and `authGroupLayer` reads `SsoRedirect` and `PublicDocumentCacheControl`. `groupLayers` provides all three from its options.

`Http.make` and `Http.makeAsync` are unchanged.
