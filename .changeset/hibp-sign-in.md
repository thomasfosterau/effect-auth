---
"@thomasfosterau/effect-auth": minor
---

`HaveIBeenPwnedPlugin` takes `checkOnSignIn: "mark" | "refuse"` to re-check a password at sign-in, after it checks out and before the session: `"mark"` sets the client-hidden `passwordCompromised` user attribute (cleared by a clean check, a reset or a change), `"refuse"` fails with `PwnedPasswordError`. An unavailable API never blocks a sign-in. The new `afterPasswordVerified` hook fires on every correct password in `EmailPasswordService.signIn` and `UsernameService.signIn`.
