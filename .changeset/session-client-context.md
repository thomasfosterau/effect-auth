---
"@thomasfosterau/effect-auth": minor
---

Sessions record where they were issued, coarsely, under the new `clientContext` issuance attribute: the browser and OS family, a keyed digest of the /24 or /64 network and the country, never a raw address or a full user agent (`ClientContext`, `ClientIP.networkPrefix`, `RootSecret.networkHasher` with a new `client-network` purpose). `Http.make` takes a `clientGeo` country source (`ClientContext.cloudflareCountry`, `ClientContext.countryHeader`), and the new `SessionGeoBindingPlugin` refuses a session presented from another country than it was issued in, with `SessionLocationChangedError` (`401` over HTTP). `HookError` gains that error. The `./client/testing` fixture takes `hooks` and `clientGeo`.
