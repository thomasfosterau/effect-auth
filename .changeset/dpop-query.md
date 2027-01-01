---
"@thomasfosterau/effect-auth": patch
---

Accept a DPoP proof on a request whose URL has a query string. `ResourceServer.authenticate` compared the proof's `htu`, without its query, with the whole request URL, so it refused every DPoP-bound token sent with a query. Both are now compared without query and fragment (RFC 9449 §4.3), as they are for `SessionBinding.verifyDpopProof` and the provider's `verifyAccessToken`.
