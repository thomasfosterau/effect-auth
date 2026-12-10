---
"@thomasfosterau/effect-auth-drizzle": minor
---

Add `AuditStore` (`./AuditStore`) for the core's tamper-evident `AuditLog`, over the new `auditRecords` and `auditCheckpoints` tables (`effect_auth_audit_records`, `effect_auth_audit_checkpoints`) in every dialect's `tables` and `migrationStatements`. It only inserts and selects; an append of a taken sequence writes nothing, so concurrent writers keep one chain. `DrizzleRowSelectFiltered.orderBy` now returns `DrizzleRowSelectOrdered`, which can still be cut by `limit`.
