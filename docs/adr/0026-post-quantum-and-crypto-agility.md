# Post-quantum readiness and crypto agility

effect-auth keeps its secrets with symmetric primitives at 256-bit strength and signs with
public-key ones. A cryptographically relevant quantum computer breaks the second group (Shor) and
only halves the first (Grover), and an unexpected classical or AI-assisted advance can break any
single algorithm. This record states how the library meets both (audit of December 2026).

## Decision

1. **Symmetric primitives stay at 256 bits.** Secrets at rest are AES-256-GCM under per-purpose
   HKDF-SHA256 keys from a root secret of at least 32 bytes; signed cookies and peppers are
   HMAC-SHA256; bearer tokens are 256 random bits stored as SHA-256 digests. Nothing new uses a
   128-bit key, a 128-bit token or SHA-1 outside a protocol that fixes it (HOTP/TOTP, Have I Been
   Pwned).
2. **No public-key encryption or key agreement in the library.** Nothing it stores or sends can be
   recorded now and decrypted later. Transport security is the runtime's: Node 24 negotiates
   hybrid X25519MLKEM768 TLS by default.
3. **Post-quantum signatures are the default wherever the library chooses the algorithm and a
   fallback exists.** Passkeys offer ML-DSA (RFC 9964) ahead of ES256, RS256 and EdDSA when the
   runtime verifies ML-DSA; an authenticator without it still gets a classical passkey.
4. **Classical signatures stay where others verify or choose them.** JWT access tokens and OIDC
   `id_token`s stay ES256 by default until `effect/jose` and their verifiers support ML-DSA; then
   ML-DSA is offered as an opt-in beside a classical key, and hybrids only once they are an RFC.
   Third-party tokens (OAuth providers, Cloudflare Access, SAML IdPs) are verified under an
   algorithm allow-list and the RSA 2048-bit floor.
5. **Every stored or signed artefact names its algorithm or format version, and every key and
   secret can rotate without downtime.** That is what lets one algorithm be replaced after an
   unexpected break. Password hashes, passkeys, JWT keys and sealed secrets do, and the session
   cache and trusted-device cookies name their signature scheme (`v1.`, HMAC-SHA256 over the
   scheme and the body). Bearer-token digests and peppered codes are bare hex (SHA-256 and
   HMAC-SHA256), because they are looked up by equality: a successor algorithm writes a prefixed
   form (`<algorithm>:<hex>`), and lookups try it first and the bare form second until the bare
   rows have expired or been rewritten. The root secret and the JWT signing key rotate without
   downtime.

6. **A crypto profile (`classic`, `fips`, `cnsa2`) bounds the algorithms**, checked when each
   service's layer is built (amended December 2026). `fips` refuses EdDSA and every password
   hasher but PBKDF2; `cnsa2` allows ES384 JWTs (until ML-DSA-87 reaches `effect/jose`), ML-DSA-87
   passkeys and PBKDF2-SHA512. Under `cnsa2` bearer-token digests are SHA-384, written
   `sha384:<hex>` and looked up before the bare SHA-256 form, as item 5 foresaw. The root secret's
   keys are HKDF-SHA384 (info `effect-auth/<purpose>/v2`), sealed values are written `v3.`, the
   peppers HMAC-SHA384 (`sha384:<hex>`, `$pepper-v2$`) and the signed cookies HMAC-SHA384 (`v2.`),
   each read beside the SHA-256 form, through the markers in item 5. See the
   [crypto profiles guide](../guides/crypto-profiles.md).

## Consequences

- An ML-DSA passkey verifies only on a runtime with ML-DSA (Node 24.7 or later, or Workers with
  `webcrypto_modern_algorithms`); a deployment that stores one must stay on such a runtime.
- Signing keys must be retired, not only rotated: a key published today could be broken later.
- Password storage is defended against better guessing (including AI-assisted candidate lists) by
  cost, a pepper and length, not by new algorithms.
