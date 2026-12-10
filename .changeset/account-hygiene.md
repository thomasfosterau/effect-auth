---
"@thomasfosterau/effect-auth": minor
---

Add account hygiene primitives (ISM-1404, ISM-1647, ISM-1648, ISM-2011):

- A per-user `phishingResistantOnly` mark, set with `AdminService.setPhishingResistantOnly`. While it is on, `SessionService.createSession` issues that user an interactive session only from a passkey sign-in, and `ReauthenticationService` refuses any other step-up, both with the new `PhishingResistantRequiredError` (`PHISHING_RESISTANT_REQUIRED`, `403` over HTTP). Turning it on revokes the user's sessions.
- `AdminConfig.privilegedRevalidationPeriod`: `setRole` stamps `roleRevalidateBy` on a user it makes an administrator, `AdminService.revalidateRole` lets another administrator renew it, and past it `requireAdmin` refuses with `AdminError` `code: "ROLE_REVALIDATION_REQUIRED"`.
- `AccountActivityStore` records each interactive sign-in, and `AccountHygieneService` (`layer`, or `layerScheduled` with a `Schedule`) bans accounts idle past a configured period and revokes their sessions, API keys, OIDC tokens and pending grants. `./sql` adds the `auth_account_activity` table (run `migrate`) and `AccountActivityStoreLayer`, now part of `layer`; `Testing.memoryAccountActivityStore` is the in-memory store.
