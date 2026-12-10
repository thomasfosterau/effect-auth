---
"@thomasfosterau/effect-auth": minor
---

Add crypto profiles (`./CryptoProfile`, `Auth.CryptoProfile`): `classic` (the default), `fips` and `cnsa2`, set with `CryptoProfile.layer(profile)`. Each service checks its algorithms against the profile when its layer is built and dies with `CryptoProfileError` on one it refuses: `JwtService` and `RemoteJwksVerifier` (no EdDSA under `fips`, ES384 only under `cnsa2`), the WebAuthn service (no EdDSA under `fips`, ML-DSA-87 only under `cnsa2`) and every service that takes a `PasswordHasher` (PBKDF2 only under `fips`, `pbkdf2-sha512` only and no pepper under `cnsa2`). `WebAuthnConfig.algorithms` is a COSE allow-list that narrows the passkey algorithms for any profile; a stored passkey outside it is refused at sign-in. `Password.pbkdf2Hasher({ hash: "sha512" })` writes `pbkdf2-sha512` hashes (210,000 iterations by default), and `PasswordHasher.wraps` names the hasher a peppered one wraps.
