---
"@thomasfosterau/effect-auth": patch
---

The `SecondFactorGate` now counts however it is wired. Every sign-in service resolves the gate and `SecondFactorExemptMethods` where its layer is built, and reads them again on each call, so a gate given with `Layer.provide` is honoured as well as one merged beside the service. Before, the gate was read only from the request's context, so providing it with `Layer.provide` silently turned the second factor off. `Email.resolveSecondFactorCheck` (and its `SecondFactorCheck` type) is the same check for a host's own service.
