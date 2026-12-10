---
"@thomasfosterau/effect-auth": minor
---

Bind the library's own sessions to a client key with DPoP (RFC 9449). With `Http.make`'s new `sessionDpop` option (off by default) and an `OidcJwtReplayStore` in `services`, a sign-in or device-token request carrying a `DPoP` proof gets a session bound to the proof's key (`Types.DPOP_JKT_ATTRIBUTE`), and the device grant answers `token_type: "DPoP"`. A bound session then validates only as `Authorization: DPoP <token>` with a fresh proof by that key on each request; a bearer or cookie presentation, another key, a missing or replayed proof are refused, and the session cookie cache never snapshots it. `sessionDpop: { origin }` sets the public origin a proof's `htu` is checked against behind a proxy. The new `SessionBinding` module (`verifyDpopProof`, `PresentedDpopKey`, `requirePresentedKey`, `boundKey`) lets a host that serves the HTTP groups itself do the same. The server fixture in `./client/testing` takes a `sessionDpop` option.
