# Crypto profiles: FIPS 140-3 and CNSA 2.0

A crypto profile names the algorithms a deployment allows. Each service checks its own choices against it when its layer is built, and dies with `CryptoProfileError` (naming the profile and the choice) on one the profile refuses, so a misconfigured app fails to start rather than run on an unapproved algorithm.

```ts
import * as Layer from "effect/Layer";
import { CryptoProfile } from "@thomasfosterau/effect-auth";

const services = Layer.mergeAll(/* your services */).pipe(
  Layer.provide(CryptoProfile.layer("fips")),
);
```

Unprovided, the profile is `classic`: everything the library supports.

## What each profile allows

|                                                                | `classic`                                | `fips`                                                     | `cnsa2`                     |
| -------------------------------------------------------------- | ---------------------------------------- | ---------------------------------------------------------- | --------------------------- |
| JWT signing and verifying (`JwtService`, `RemoteJwksVerifier`) | every supported JWS algorithm            | ECDSA, RSASSA-PSS and RSASSA-PKCS1-v1_5; no EdDSA          | ES384                       |
| Passkeys (COSE)                                                | ML-DSA-65, -44, -87, ES256, RS256, EdDSA | the same without EdDSA (-8)                                | ML-DSA-87 (-50)             |
| Password hashing                                               | any hasher                               | PBKDF2 (`pbkdf2-sha256`, `pbkdf2-sha512`), peppered or not | `pbkdf2-sha512`, unpeppered |

- **EdDSA under `fips`.** FIPS 186-5 approves EdDSA, but OpenSSL FIPS providers validated before 3.5 do not include it, so the profile leaves it out.
- **`cnsa2` signatures.** CNSA 2.0 wants ML-DSA-87. `effect/jose` cannot sign JWTs with ML-DSA yet, so JWTs use CNSA 1.0's ES384 until it can. Passkeys are ML-DSA-87 alone: an authenticator without it cannot register, and the runtime must verify ML-DSA (Node 24.7 or later; workerd with `webcrypto_modern_algorithms`), or the WebAuthn layer dies with `WebAuthnConfigError`.
- **Passwords.** Argon2id and scrypt are not approved (SP 800-132 approves PBKDF2). Under `cnsa2` use `Password.pbkdf2Hasher({ hash: "sha512" })`, peppered (`Password.pepperedHasher`) or not; the pepper is HMAC-SHA384 there.
- **Passkeys stored before.** A passkey of an algorithm the profile (or `WebAuthnConfig.algorithms`) no longer accepts is refused at sign-in, not only at registration.

`WebAuthnConfig.algorithms` narrows the passkey algorithms further, for any profile: `{ algorithms: [-50, -7] }` registers and accepts ML-DSA-87 and ES256 only. It never widens what the profile allows.

- **Token digests.** Under `cnsa2` every bearer token (session ids, reset, verification and magic links, one-time tokens, API keys, OIDC codes and tokens, device codes, OAuth states) is stored as its SHA-384 digest, written `sha384:<hex>`. A token stored before the switch keeps working: each lookup tries the SHA-384 digest first and the SHA-256 one second, so sessions and API keys survive turning `cnsa2` on, and short-lived tokens expire as usual. Switching back to another profile reads only SHA-256 digests, so tokens issued under `cnsa2` stop working.

## Keys and MACs

CNSA 2.0 asks for SHA-384 or SHA-512, so under `cnsa2` the root secret's per-purpose keys are HKDF-SHA384 (info `effect-auth/<purpose>/v2`) and every keyed hash is HMAC-SHA384. The other profiles keep HKDF-SHA256 and HMAC-SHA256, which are FIPS-approved. AES-256-GCM, used for everything sealed at rest, satisfies both. Switching to `cnsa2` needs no migration step: what was keyed before keeps working, and is moved over as it is next written.

- **Sealed secrets** (TOTP secrets, OAuth provider tokens, SSO client secrets) are written `v3.` under the HKDF-SHA384 key. `v2.` values still open, and a TOTP secret is resealed the next time its code is proved. Either profile opens both formats.
- **The OTP and backup-code pepper** is HMAC-SHA384, stored as `sha384:<hex>`. Codes and backup codes stored before still match under `cnsa2`.
- **The password pepper** writes `$pepper-v2$`. A `$pepper-v1$` hash still verifies and is rehashed at the next sign-in. Either profile verifies both.
- **JWT private keys and audit checkpoints** are keyed under the HKDF-SHA384 key. Keys and checkpoints from before still open and verify, under either profile.
- **Trusted-device cookies** are signed `v2.` with HMAC-SHA384. `v1.` cookies verify until they expire. A device trusted under `cnsa2` is stored by its token's SHA-384 digest, so after switching back it must be trusted again.
- **The session cookie cache** is signed by the HTTP tier, which does not read the profile: set `cookie.cache.hmac: "sha384"` (the `v2` scheme) under `cnsa2`. Cookies of either scheme are read.
- **The PKCE verifier** is HMAC-SHA384 (64 characters), so an OAuth sign-in that is under way at the switch fails once.
- **A custom `RootSecret`** must provide `sha384` (the HKDF-SHA384 keys) for `cnsa2`; without it, every keyed layer dies with `CryptoProfileError`.

## Running on a validated module

A profile limits which algorithms the library uses; it does not make the crypto underneath validated. For FIPS 140-3, run on a Node.js linked against an OpenSSL 3 FIPS provider that holds a CMVP certificate, configured in `openssl.cnf`, and start Node with `--force-fips` (or `--enable-fips` and check `crypto.getFips()` at startup), so the Web Crypto calls the library makes go through the validated module. Cloudflare Workers' crypto is not FIPS-validated. Keys a policy wants kept in an HSM go through the `Signer` seam ([SECURITY.md](../SECURITY.md)); since a signer's keys are known only when it is asked, `JwtService.layerWithSigner` checks the profile at each sign instead of at build, and refuses a key the profile does not allow with a `JwtError`.
