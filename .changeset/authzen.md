---
"@thomasfosterau/effect-auth": minor
---

Adds `AuthZen` (`./AuthZen`), the OpenID AuthZEN Authorization API 1.0. `pdpLayer` and `routes` serve the `Authorizer` as a policy decision point: evaluation, evaluations with all three semantics, metadata, and an optional resource search that refuses what it cannot enumerate. `remote` is a policy decided by an external PDP, which fails closed. `AuthorizationModel` gains `callerSuppliable` (entity types and actions) and `callerSuppliableContext`, which name what a caller may assert; the default is nothing.

Also adds `Policy.all`, a permit that needs every one of its policies to match. `Authorizer.layer` accepts custom policies with requirements, which become the layer's. `Authorizer` gains `readScope`, and `decideRequest` an optional second argument for caller-supplied attributes; a hand-written `Authorizer` implementation must add `readScope`.
