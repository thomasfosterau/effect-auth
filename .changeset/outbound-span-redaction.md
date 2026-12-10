---
"@thomasfosterau/effect-auth": patch
---

`OutboundHttp.send` redacts every query value in the HTTP client's span (`url.full`, `url.query`) and errors, so an outbound lookup by email (such as a WorkOS `byEmail`) or a `login_hint` no longer reaches a trace.
