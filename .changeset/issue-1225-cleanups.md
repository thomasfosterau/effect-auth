---
"@thomasfosterau/effect-auth": patch
"@thomasfosterau/effect-auth-argon2": patch
---

Small cleanups from the architecture audit: second-factor gate adapters keep the domain error as `cause` on the `AuthError` they raise (the shared `totpSecondFactorGate` is exported from `MultiFactor` and reused by `TrustedDevice`); `PasswordHasher.needsRehash` now returns `Effect<boolean, HashingError>` instead of a synchronous boolean, removing `Effect.runSyncExit` from library code (breaking for custom hashers); an orphaned JSDoc on `requireUsableConfig` is moved to the function it documents.
