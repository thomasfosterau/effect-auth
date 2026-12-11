---
"@thomasfosterau/effect-auth": minor
---

Absence is an `Option` in more of the public API (breaking):

- `ClientIP.ClientIP`'s `ip` is `Option<string>`, and `resolveClientIP`, `parseIpLiteral`, `canonicalIPv6`, `expandIPv6`, `ipv4ToUint32` and `ipv6ToBigInt` answer `Option` instead of `undefined`. Provide the service as `{ ip: Option.some("203.0.113.7") }`.
- `Guard`: `decideRole` and `decideOwnerOrRole` take the viewer as `Option<User>` (and the owner id as `Option<string>`); `roleCapabilities` and `ownedCapabilities` take `Option<User>`, and `ownedCapabilities`' owner accessor answers `Option<string>`.
- `SessionContext.layer` and `toOption` take a session or an `Option` of one, and `viewerLayer` a user or an `Option` of one; `null` and `undefined` are no longer accepted. Wrap a framework's nullable value with `Option.fromNullishOr`.
- `@thomasfosterau/effect-auth/testing`: `runAs`, `layerAs`, `runAsViewer` and `viewerLayerAs` take `Option.none()` for an anonymous caller instead of `null`, and `GuardExpectations` cases carry `Option<User>`.
- `Cipher.derToP1363` answers `Option<Uint8Array>`.
