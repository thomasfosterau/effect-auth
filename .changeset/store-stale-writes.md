---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": minor
"@thomasfosterau/effect-auth-orm": minor
---

Closes races in which a write made from an earlier read undid a security change, and bounds the work a forwarded certificate chain can cause.

- **Breaking for `ApiKeyStore` implementers:** `update` is now `update(id, changes)`, writes only the fields `changes` names, and answers `None` for an unknown key. It used to replace the whole record, so renaming a key while it was being used restored the use, and renaming it while it was being disabled re-enabled it. `applyApiKeyChanges` is the new contract as a pure function, and `apiKeyStoreConformance` checks it. The `EditApiKey` command of the API key aggregate carries `changes` instead of `key`.
- A dynamically registered OIDC client that updates itself no longer undoes an operator's disable or delete that lands while its `sector_identifier_uri` or the registration policy is being checked.
- The in-memory stores for SCIM connections, organization domains, passkeys, one-time-code second factors and OIDC clients no longer create a record that is gone on `update`. A SCIM request in flight brought back a connection revoked meanwhile, with its token.
- `PendingMultiFactorStoreKV`: a failed attempt being counted no longer brings back a challenge that was redeemed or deleted meanwhile.
- On SQLite, a read scope's "every element is within" test refuses a list holding a JSON `null`, as the kernel and PostgreSQL do. It used to let the row through. `ReadScope.Row` arrays may now hold `null`.
- A certificate path search verifies at most 100 signatures. CA certificates that all issue one another made it try every ordering of them, in a forwarded client certificate chain or a passkey attestation.
- The DER reader no longer overflows the stack on an element with thousands of children, nor takes quadratic time over a long object identifier or a long list of names.
