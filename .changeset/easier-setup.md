---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-orm": minor
"@thomasfosterau/effect-auth-sveltekit": minor
---

Setting up an app takes one layer and, on SvelteKit, one call.

- **`Auth.Services.layer`** (also `@thomasfosterau/effect-auth/Services`) holds every service `Http.make` requires: sessions, users, email and password, verification, password reset, the rate limiter and the root secret. Give it your stores and an `EmailSender`. Verification and password-reset emails carry the link to your page as `params.url`.
- **`SvelteKit.make`** (`@thomasfosterau/effect-auth-sveltekit`) runs auth inside a SvelteKit app and answers the `handle` hook, which also serves the auth API, and the `signIn`, `signUp` and `signOut` form actions.
- **`Preset.layerMigrated(Migrator)`** (`@thomasfosterau/effect-auth-orm`) migrates the database and provides every store over it.
- **`@thomasfosterau/effect-auth-sveltekit` now has a required peer, `@thomasfosterau/effect-jsonapi`**, which the auth handler needs. Install it beside the package.
- **`emailCallbacks` wires straight into the services.** `sendVerificationEmail`, `sendResetPassword` and `sendMagicLink` fail with the error their configs expect (`EmailVerificationError`, `PasswordResetError`, `MagicLinkError`), with the `AuthError` they used to fail with as its `cause`.
- `memoryStores` in `@thomasfosterau/effect-auth/testing` includes `PasswordResetUserStore`, so a password reset works over it.
