---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-sveltekit": patch
---

Absence is an `Option` in the rest of the core's public API (breaking), and `effect/prefer-option-over-null` now holds everywhere in the core:

- `SessionResolution`: a `CredentialSource`'s `header` and `cookie` answer `Option<string>`, and `extractApiKey` and `extractSessionToken` answer `Option<string>`.
- `Hooks.authenticationSubject` answers `Option<string>` (`None` for an attempt that names no account).
- `OutboundHttp.UrlPolicy` (and so `IdpUrlPolicy`, `allowAnyUrl`) answers `Option<string>`: the refusal, or `None` to allow.
- `Redirect.safeRedirect` takes the target as a `string` or an `Option<string>`; `null` and `undefined` are no longer accepted.
- `CacheControl.mergeNoStore` takes the existing header as an `Option<string>`.
- `KeyValueStores.KeyValueStoreTake`'s `take` answers `Option<string>`.
- `ManagedUser.verifiedDomains` and `isManagedUser` take the domain store as an `Option`.
- `OwnedAccess.OwnedRow`'s `ownerId` is an `Option<string>`.
- `RemoteJwks`: a `Pick` and `KeySet.key` answer `Option<JsonObject>`.
- `SessionCookieCache.resolveSessionCache` and `encodeSessionCacheCookie` answer an `Option`.
- `TrustedDevice.TrustedDeviceCookieRef` holds an `Option<string>`.
- `User.onlyAttributes` answers `Option<Attributes>`.
- `OptionalSecretConfig.optionalSecret` is a `Config<Option<Redacted>>`.
- `Jwt.remoteJwksVerifier`'s `tokenType: false` skips the `typ` check (was `null`).
- `Email.SecondFactorCheck` and `Email.secondFactorChallenge` answer `Option<SecondFactorChallenge>`: `None` when no second factor is due.
- `Http.RemoteSessionOptions.clientAddress` answers `Option<string>`.
- `Sso.SamlCallbackOptions.browserState` is an `Option<string>`.

The SvelteKit credential actions pass their redirect target to `safeRedirect` as an `Option`; their behaviour is unchanged.
