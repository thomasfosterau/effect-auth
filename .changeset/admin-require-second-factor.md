---
"@thomasfosterau/effect-auth": minor
---

Add `AdminConfig.requireSecondFactor` (default off). When it is set, an administrator with no verified second factor is refused by every `AdminService` method and every platform-admin HTTP gate (SSO providers, OAuth clients, domain attestation) with `AdminError` `code: "SECOND_FACTOR_REQUIRED"` (a `403` whose `meta.code` says so), which the app can turn into an enrolment prompt. A factor is a verified TOTP enrolment in the `MultiFactorStore` by default (the layer dies without one), or whatever `AdminConfig.hasSecondFactor` reports. `AdminService.requireAdmin` is the new gate, and `isAdmin` stays the role-and-id rule. `ErrorCode.SECOND_FACTOR_REQUIRED` is new.
