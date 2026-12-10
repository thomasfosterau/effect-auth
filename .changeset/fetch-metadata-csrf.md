---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-sveltekit": minor
---

`Http.make`'s CSRF check reads Fetch Metadata first. A write's `Sec-Fetch-Site` decides before its `Origin`: `same-origin` passes, `same-site` and `cross-site` pass only with an `Origin` that is the request's own or in `trustedOrigins`, and `none` or an unknown value is refused (`403`). Without it, `Origin` and then `Referer` decide as before.

**Breaking:** a write that carries the session cookie (or the multi-session device list) and none of `Sec-Fetch-Site`, `Origin` and `Referer` is now refused with `403`. Bearer and API-key callers send no cookie and are unaffected. A server-side caller that forwards a browser's cookie must forward its `Origin` or `Sec-Fetch-Site` too: `RemoteSession` now forwards `sec-fetch-site` by default (`defaultForwardedHeaders`), and the SvelteKit actions forward it beside `origin`. To roll the check out, set `csrf: { fetchMetadata: "report" }`, which logs each request the check would refuse and applies only the `Origin` / `Referer` check. `./client/testing`'s `makeCookieJarFetch` sends `Sec-Fetch-Site: same-origin`, as a browser does.
