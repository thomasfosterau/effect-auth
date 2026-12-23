---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-orm": minor
"@thomasfosterau/effect-auth-drizzle": minor
---

**Breaking for custom stores:** three service writes no longer write back a whole record they read earlier, so a change that lands in between is kept. Each store below gains a required method; the conformance suites in `/testing` check them.

- `SessionStore.setAttributes(sessionId, { set, unlessPresent? })` merges attributes into the stored session. Overlapping `setSessionAttributes` calls both land, and a session can no longer lose its device key to one, or be bound twice. `setSessionAttributes` now fails with `SessionNotFoundError` for a session revoked meanwhile.
- `CredentialStore.rename(credentialId, name)` writes only a passkey's name, so a rename no longer rolls back the signature counter of a sign-in that landed meanwhile.
- `OrganizationDomainStore.recordVerification(checked, result)` records a DNS check only while the claim is as it was checked. `verifyDomain` no longer overwrites an operator's attestation, and answers the claim as it now stands.
