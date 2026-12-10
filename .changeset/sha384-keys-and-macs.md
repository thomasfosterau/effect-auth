---
"@thomasfosterau/effect-auth": minor
---

Under the `cnsa2` crypto profile, the root secret's keys are HKDF-SHA384 (info `effect-auth/<purpose>/v2`) and the keyed hashes HMAC-SHA384: sealed secrets are written `v3.`, the OTP and backup-code pepper `sha384:<hex>`, the password pepper `$pepper-v2$`, and trusted-device cookies `v2.`; JWT private keys and audit checkpoints are keyed under the new keys. Everything keyed before still opens, matches or verifies, so switching needs no migration. `RootSecret` gains an optional `sha384` member (required for `cnsa2`), `keySets`, `deriveKeyIn` and `KeySuite`; `Cipher.secretSealer` takes `sha384` and `sealIn`; `SessionCacheConfig.hmac: "sha384"` signs the cookie cache with HMAC-SHA384; `Cipher.hmac` accepts `"sha384"`; and `cnsa2` now accepts `Password.pepperedHasher` over PBKDF2-SHA512. Other profiles are unchanged.
