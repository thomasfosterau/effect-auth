---
"@thomasfosterau/effect-auth": minor
---

A signed-in account without a password can set one through `EmailPasswordService.changePassword` and `PATCH /users/me/password` by omitting `currentPassword`, on its own non-impersonation session created within the new `EmailPasswordConfig.reauthenticationMaxAge` (default 5 minutes); the new password runs the `beforeSetPassword` hooks and other sessions are revoked as for a change. `currentPassword` is now optional on `ChangePasswordInput` and the wire payload. An account that has a password still needs it: omitting it fails with `ReauthenticationRequiredError` (`403`, `REAUTHENTICATION_REQUIRED`), which joins `changePassword`'s error channel.
