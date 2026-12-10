---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": patch
---

The first proof of an address now removes every pending grant the earlier holder could come back with, not only their credentials: an approved device grant not yet polled, an OIDC authorization code not yet exchanged, a one-time token, a password-reset token and a pending email-change or deletion token. A ban and SCIM deactivation (`revokeStandingAccess`) also remove the device grants, OIDC codes and one-time tokens, and deleting a user deletes them.

A password reset is now a mailbox proof like the others: on an unverified address it runs the first proof before writing the new password, so a squatter's API keys, passkeys, OAuth links and multi-factor enrolment go, and it refuses a link once the account no longer holds the address it was sent to.

Breaking for custom stores: `DeviceAuthorizationStore`, `OidcCodeStore` and `OneTimeTokenStore` each require a `deleteByUserId` (for one-time tokens, by `subject`). The memory stores, the Drizzle `DeviceAuthorizationStore` and the `./testing` conformance suites cover it.
