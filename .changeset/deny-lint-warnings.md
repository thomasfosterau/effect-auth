---
"@thomasfosterau/effect-auth": patch
---

Tidy Effect idioms the lint flagged, with no change in behaviour: `ClientCertificateSignInService.signIn` is an `Effect.fn` (its span keeps its name), the tagged errors `DeviceBoundSessionError`, `DpopProofError` and `TestingInProductionError` carry the repository's brand, and a few `Option` lookups use `Effect.fromOption` / `Effect.asSome`.
