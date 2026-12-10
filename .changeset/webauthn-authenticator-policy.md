---
"@thomasfosterau/effect-auth": minor
---

WebAuthn refuses extension outputs it did not ask for and gains an authenticator policy. A registration may carry only `credProtect`, an assertion no extension output at all, and authenticator data with bytes its flags do not announce is refused. `WebAuthnConfig.authenticatorPolicy` (`AuthenticatorPolicy`) refuses synced passkeys with `allowBackupEligible: false` and admits or refuses authenticator models with `allowedAaguids` / `deniedAaguids`, checked at registration and at every sign-in.
