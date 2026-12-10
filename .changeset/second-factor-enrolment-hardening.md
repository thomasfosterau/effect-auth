---
"@thomasfosterau/effect-auth": minor
---

Second-factor hardening. `beginChallenge` now revokes the user's earlier pending challenges, so only the newest is redeemable. `confirmEnable` refuses an enrolment that is already verified (`MultiFactorAlreadyEnabledError`, `400` over HTTP) and fires `beforeAuthenticate` before checking its code. Enrolment confirmation and backup-code regeneration are compare-and-set store writes that never undo a concurrent spend or recreate a deleted enrolment. The password checks in MFA enrolment, disable and backup-code regeneration, `changePassword` and account re-authentication fire `beforeAuthenticate`, so account lockout, captcha and rate-limit plugins count them; those endpoints can now answer `429`.

Breaking for custom stores: `PendingMultiFactorStore` gains `deleteByUserId`, and `MultiFactorStore` gains `confirm` and `replaceBackupCodes`. `./sql` adds an index on `auth_pending_multi_factor (user_id)` (run `migrate`).
