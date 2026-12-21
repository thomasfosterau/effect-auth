---
"@thomasfosterau/effect-auth": minor
---

Deprecate the `./sql` stores and schema (`layer`, `migrate`, `schemaStatements`, `purgeExpired`, every `make…Store` and `…StoreLayer`). Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`) instead: its `migrate` moves a database `./sql`'s `migrate` created onto its tables, keeping the rows. `./sql` will be removed in a later 0.x minor; `readScopeWhere` stays.
