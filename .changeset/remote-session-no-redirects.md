---
"@thomasfosterau/effect-auth": patch
---

`Http.RemoteSession` no longer follows redirects. `relay` returns a `3xx` from the auth service untouched, with its `Location` and `Set-Cookie`, so the browser navigates and keeps its cookie; `read` and `readApiKey` fail with `RemoteSessionError` on one. Before, a real `fetch` followed the redirect server-side, sending the forwarded headers (an API key, `origin`) to the redirect target and serving its body from the app's origin. `relay(request)` without a `path` now forwards the query string too.
