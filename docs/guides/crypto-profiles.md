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
- **Passwords.** Argon2id and scrypt are not approved (SP 800-132 approves PBKDF2). Under `cnsa2` use `Password.pbkdf2Hasher({ hash: "sha512" })`; the pepper (`Password.pepperedHasher`) is HMAC-SHA256, so `cnsa2` refuses it.
- **Passkeys stored before.** A passkey of an algorithm the profile (or `WebAuthnConfig.algorithms`) no longer accepts is refused at sign-in, not only at registration.

`WebAuthnConfig.algorithms` narrows the passkey algorithms further, for any profile: `{ algorithms: [-50, -7] }` registers and accepts ML-DSA-87 and ES256 only. It never widens what the profile allows.

- **Token digests.** Under `cnsa2` every bearer token (session ids, reset, verification and magic links, one-time tokens, API keys, OIDC codes and tokens, device codes, OAuth states) is stored as its SHA-384 digest, written `sha384:<hex>`. A token stored before the switch keeps working: each lookup tries the SHA-384 digest first and the SHA-256 one second, so sessions and API keys survive turning `cnsa2` on, and short-lived tokens expire as usual. Switching back to another profile reads only SHA-256 digests, so tokens issued under `cnsa2` stop working.

## Not covered yet

The OTP pepper, signed cookies and the root secret's key derivation are HMAC-SHA256 and HKDF-SHA256 in every profile. They are FIPS-approved, but CNSA 2.0 asks for SHA-384 or SHA-512; moving them to HMAC-SHA384 and HKDF-SHA384 is the remaining part of this work. AES-256-GCM, used for everything sealed at rest, satisfies both.

## Running on a validated module

A profile limits which algorithms the library uses; it does not make the crypto underneath validated. For FIPS 140-3, run on a Node.js linked against an OpenSSL 3 FIPS provider that holds a CMVP certificate, configured in `openssl.cnf`, and start Node with `--force-fips` (or `--enable-fips` and check `crypto.getFips()` at startup), so the Web Crypto calls the library makes go through the validated module. Cloudflare Workers' crypto is not FIPS-validated. Keys a policy wants kept in an HSM go through the `Signer` seam ([SECURITY.md](../SECURITY.md)); since a signer's keys are known only when it is asked, `JwtService.layerWithSigner` checks the profile at each sign instead of at build, and refuses a key the profile does not allow with a `JwtError`.
