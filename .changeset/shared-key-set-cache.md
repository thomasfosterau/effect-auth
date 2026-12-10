---
"@thomasfosterau/effect-auth": patch
---

Cloudflare Access now caches its key set through the same `RemoteJwks` policy as the OAuth, SSO and One Tap verifiers (fresh for `keysTtl`, a forced refetch at most once per `minRefreshInterval`, the last keys kept when a refetch fails), and `JwtService` serialises creating its first key with a `Semaphore` instead of a hand-built `Deferred` hand-off. Behaviour is unchanged.
