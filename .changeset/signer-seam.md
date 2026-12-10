---
"@thomasfosterau/effect-auth": minor
---

Add a `Signer` seam (`./Signer`, `Auth.Signer`) so JWT and OIDC `id_token` signing keys can stay in a KMS or HSM. `JwtService.layerWithSigner(config)` signs through the `Signer.Signer` in context (`activeKey`, `keys`, `sign(keyId, signingInput)`, `rotate`) and verifies against its public keys; `JwtService.layer` is unchanged and uses `Jwt.keyStoreSigner`, the `JwtKeyStore`-backed default. `Signer.ecdsaDerToJose` converts the DER ECDSA signatures KMS APIs return, `Signer.fromPrivateKeys` wraps keys already in the process, and `RootSecret.layerEffect` takes the root secret from an effect (a secret manager or KMS) at layer build.

Breaking: `JwtService.rotateKey` now answers the new key as a `Signer.SignerKey` (`id`, `algorithm`, `publicKey`, `retiredAt?`) rather than a `JwtKeyPair`, and `Jwt.makeWithSigner` joins `Jwt.make`.
