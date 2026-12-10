---
"@thomasfosterau/effect-auth": patch
"@thomasfosterau/effect-auth-drizzle": patch
---

A store that compares strings loosely (MySQL's default `utf8mb4_0900_ai_ci`) no longer leaks or aliases organization data. `OrganizationService` keeps only invitations addressed to exactly the address it looked up, so `GET /invitations` never lists `josé@…`'s invitation to the holder of `jose@…`, and only a custom role named exactly as asked, so `Owner` never stands in for `owner`. The drizzle MySQL tables declare those columns (invitation `email` and `role`, member `role` and `previous_role`, `default_role`, custom role `role`, domain `domain`) `utf8mb4_bin`; tables created earlier keep their collation until altered (the Drizzle guide has the statement). Drizzle's `IdentifierStore.replace` now releases the old identifier with a compare-and-swap and takes its claim back when it loses, so two concurrent email-change confirmations no longer leave the account holding both new addresses. `Testing.identifierStoreConformance` gains a concurrent-replace case.
