---
"@thomasfosterau/effect-auth": minor
---

Add `./SharedSignals`, the OpenID Shared Signals Framework. `SsfReceiver` verifies CAEP and RISC events from configured transmitters, pushed to `POST /ssf/events` or polled, and by default ends the sessions of the users they name. `SsfTransmitter` serves `/.well-known/ssf-configuration` and stream management, and `SharedSignalsPlugin` sends `session-revoked` and `credential-change` to receivers with retries. See the [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/shared-signals.md).

- `JwtService` gains `signSecurityEvent`; a hand-written `JwtService` needs it.
- `afterSessionsEnded` also names the user whose sessions a `"sessions"` event lists (`userId`).
