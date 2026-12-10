---
"@thomasfosterau/effect-auth": minor
---

`SessionConfig.sessionExpiresIn.updateAge` now defaults to `min(idlePeriod / 2, 1 day)` instead of `0`, so `validateSession` writes the refreshed session to the store at most once per window rather than on every request. Expiry and the idle timeout are still checked on every call, but `lastActivityAt` moves at most once per window, and the idle timeout counts from the last write. Set `updateAge: 0` to keep writing on every request.
