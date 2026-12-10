---
"@thomasfosterau/effect-auth": minor
---

`Permission.parsePermission` and `MultiFactor.generateOtpUri` return a `Result` instead of throwing. `parsePermission` answers `Result<PermissionRef, InvalidPermissionStringError>` and `generateOtpUri` answers `Result<string, OtpUriError>`; both error classes are now exported. Callers that caught the throw unwrap the `Result` instead, for example with `Result.getOrThrow` or, inside an Effect, `Effect.fromResult`. The WebAuthn codec the passkey ceremonies use returns `Result`s too, with no change to what it accepts or refuses.
