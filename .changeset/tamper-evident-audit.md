---
"@thomasfosterau/effect-auth": minor
---

Add a tamper-evident audit trail (`./AuditLog`). `AuditLog` appends records to a SHA-256 hash chain over an `AuditStore`, signs a checkpoint of the head every `checkpointEvery` records and every `checkpointInterval` through an `AuditCheckpointSigner` (`layerSigner`: the `Signer`'s active asymmetric key, verified against its public JWKs; `layerRootSecret`: HMAC under the root secret's new `audit-checkpoint` key), and `verify` walks the chain and reports the first gap, broken link, edited record, bad checkpoint or truncated tail. Concurrent writers across processes keep one linear chain.

`AuditLogPlugin` (`./Plugins`) logs what `AuditPlugin` logs and appends each event to the chain; with `strict: true` an append failure fails the audited operation instead of being logged. `auditAuthorizationDecisionTo(auditLog, options)` does the same for authorization denials. `./sql` adds `auth_audit_records` and `auth_audit_checkpoints` (insert-only) and `AuditStoreLayer`, which `layer` now includes; `./testing` adds `memoryAuditStore` and `auditStoreConformance`. `docs/OBSERVABILITY.md` shows the grants and triggers that make the tables append-only.
