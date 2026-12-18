---
"@thomasfosterau/effect-auth": patch
---

`JwtService.verify` no longer re-imports the verifying public key on every call: the `Jwks` importer built by `JoseJwks.makeLocal` is memoised on a content fingerprint of the key set (ids, algorithms, public JWKs) and rebuilt only when the fingerprint changes. Verification results are identical; the per-call retirement filter still runs.
