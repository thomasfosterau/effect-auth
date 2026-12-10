---
"@thomasfosterau/effect-auth": minor
---

Security notices. New observe-only hooks fire after a password change or first password (`afterChangePassword`), a second factor added, removed or regenerated (`afterMultiFactorChange`: TOTP, passkeys, backup codes) and a wrong, reused or late second-factor code after a correct first factor (`afterSecondFactorFailure`); a failing hook is logged and never fails the change. The new `SecurityNoticePlugin` emails each verified address of the account through the `EmailSender`, detached, under the purposes `security-notice:password-reset`, `password-changed`, `multi-factor-changed` and `second-factor-failed`, which the built-in renderer covers. No notice carries a token, and failure notices are spaced by `secondFactorFailureCooldown` (default an hour).
