---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": patch
---

The OIDC provider, device grant, dual-authorization and SAML replay records now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`.

Breaking: these fields and arguments change type from `number` to `DateTime.Utc`.

- `OidcClient.createdAt` / `updatedAt`; `createdAt` / `expiresAt` on `OidcAuthorizationCode` and `OidcToken`, and `OidcToken.absoluteExpiresAt`; `OidcConsent.createdAt` / `updatedAt`; `OidcAccessTokenInfo.expiresAt`; the `expiresAt` that `OidcJwtReplayStore.claim` takes.
- `DeviceAuthorizationRecord.createdAt` / `expiresAt` / `lastPolledAt` (a request not yet polled holds the new `NEVER_POLLED`, the epoch), `DevicePollTouch.lastPolledAt`, `DeviceAuthorizationStore.settle`'s `now`, and `DeviceAuthorizationRequest.expiresAt`.
- `DualAuthorizationRequest.createdAt` / `expiresAt` / `decidedAt`, `Approval.approvedAt` / `authenticatedAt`, `Settlement.decidedAt`, and the `now` of `DualAuthorizationStore.listPending` / `addApproval` / `settle`, `applyApproval` and `applySettlement`.
- `SamlReplayRecord.createdAt` / `expiresAt`.

A store implemented outside this package converts at its boundary (`DateTime.makeUnsafe(ms)` in, `DateTime.toEpochMillis` out). Stored data and wire formats are unchanged: `./sql` keeps epoch milliseconds, the OAuth client resource and RFC 7591 response keep their numbers, and `approvalContext` still hands the policy kernel epoch milliseconds.
