---
"@thomasfosterau/effect-auth": minor
---

Two ways to wire the services that looked right and were not safe now work, or say so.

- **A store added in a later layer is swept too.** A password change or reset, a ban, a first proof of an address and an account deletion clear the user's API keys, OIDC tokens, pending grants and trusted devices from every store present when they are called, not only from those present when their own service was built. Before, an `ApiKeyStore` merged after `EmailPasswordService` kept its keys working after a password change.
- **`Http.make` names a store they still cannot reach**, because only its own service was given it (`Layer.provide`): a warning by default, and the new `RevocationConfigError` under `strict`. Keep the store in `services` with `Layer.provideMerge`.
- **`requireEmailVerification` is set once, on `EmailPasswordService`**, and `AuthLifecycleService` follows it. Breaking: a stack that sets it on both with different values, or on `AuthLifecycleService` alone, now fails to build with `AuthLifecycleConfigError`. Set alone there, it let unverified users sign in through `EmailPasswordService`; move it to `EmailPasswordService.layer({ requireEmailVerification: true })`. `AuthLifecycleConfig.requireEmailVerification` is deprecated, and still decides for an `EmailPasswordService` of another implementation that doesn't say.
