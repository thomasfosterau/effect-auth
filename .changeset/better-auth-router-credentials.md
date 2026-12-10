---
"@thomasfosterau/effect-auth-better-auth": minor
---

`BetterAuthCredentials` now sends sign-up, sign-in and sign-out through BetterAuth's own router (`auth.handler`) instead of `auth.api.*`, so BetterAuth's rate limiter, origin check and trusted origins apply to them. It needs BetterAuth's `baseURL` set; without it each call fails with `AuthError`. Pass the browser's request headers unchanged.

`usersLayer`'s `updateUserAttributes` now refuses every user column BetterAuth declares `input: false` (the admin plugin's ban columns, `twoFactorEnabled`, `additionalFields` declared so) and other known plugin authority columns, with `InvalidInputError`, as BetterAuth's own routes refuse them to a client.
