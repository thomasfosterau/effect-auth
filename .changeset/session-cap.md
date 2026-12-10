---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-alchemy-cloudflare": patch
---

Cap a user's concurrent sessions with `SessionConfig.maxSessionsPerUser` (`{ max, policy, machine, impersonation }`). Past the cap, `SessionService.createSession` evicts the user's oldest live sessions (`policy: "evictOldest"`, the default) and fires the new `afterSessionEvicted` hook for each, which `AuditPlugin` logs as `session_expired`, or refuses the sign-in with `SessionLimitError` (`SESSION_LIMIT_REACHED`, `403` over HTTP) under `policy: "refuse"`. Interactive, machine and impersonation sessions are separate pools; machine and impersonation sessions are exempt unless set to `"capped"`. The cap needs a store with the new optional `SessionStore.createWithinLimit`, which decides and writes in one atomic step: the memory store and `./sql` implement it (in a transaction holding the user's row), and the layer dies with `SessionConfigError` on a store without it or a `max` that is not a positive integer. `SessionStore.planSessionLimit` is the decision as a pure function, and `sessionStoreConformance` checks the new method when a store has it.

On D1, `effect-auth-alchemy-cloudflare`'s `Storage.layer` offers its `SessionStore` without `createWithinLimit`, since a D1 batch cannot read and write atomically, so the cap is refused at build there.
