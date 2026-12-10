---
"@thomasfosterau/effect-auth": minor
---

feat(webauthn): verify attestation statements. `WebAuthnConfig.attestation` now accepts `"direct"`, `"enterprise"` and `"indirect"`, with the new `attestationTrust` (roots, or a FIDO MDS3 BLOB read offline with `MultiFactor.AuthenticatorMetadata.read`): every `packed`, `tpm`, `android-key`, `fido-u2f`, `apple` and `none` statement is verified and its certificate chain checked against those roots. A passkey records its attestation (`WebAuthnCredential.attestation`: format and trust level, `auth_webauthn_credential_attestations` in `./sql`, the `attestation` attribute of the `passkeys` resource), `authenticatorPolicy.requireAttestation` admits only anchored passkeys, and a model the metadata reports compromised is refused. Custom `CredentialStore`s must now persist `attestation` (`Testing.credentialStoreConformance` checks it).
