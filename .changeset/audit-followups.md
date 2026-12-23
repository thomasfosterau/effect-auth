---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-orm": minor
---

Consent, Shared Signals and SCIM each close a gap the security audit found.

**OIDC consent is recorded per resource.** With several `resources` (RFC 8707), a user who approved a scope at one was not asked when the same client wanted it at another. `OidcConsent` gains `resources`, the consent page gets the `resource` it is asking about, and a request naming a resource the user has not approved asks again.

Migration: keep the new field in your `OidcConsentStore` (a nullable JSON column will do) and run `Testing.oidcConsentStoreConformance`. A record without it covers only requests that name no resource, so those users are asked once more.

**Shared Signals events that arrive out of order no longer lift a newer ban.** Under `onAccountDisabled: "ban"`, the ban records when its event happened (`attributes.banEventAt`), and an older `account-enabled` is ignored.

**The Shared Signals stream limit is atomic.** Breaking for a custom `SsfStreamStore`: `create(stream, maxPerReceiver)` now takes the limit, checks it and inserts in one atomic step, and answers an `Option`, `None` at the limit. `effect-auth-orm`'s store does.

**SCIM keeps an organization's last owner.** Deactivating the last active owner is a `409` when the organization does not manage them. A managed one is still deactivated, since the directory decides who left, and a warning is logged.
