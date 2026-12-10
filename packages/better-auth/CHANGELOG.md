# @thomasfosterau/effect-auth-better-auth

## 0.1.2

### Patch Changes

- Updated dependencies [57fa0fd]
- Updated dependencies [36735ea]
  - @thomasfosterau/effect-auth@0.12.0

## 0.1.1

### Patch Changes

- Updated dependencies [28615db]
- Updated dependencies [76a2188]
  - @thomasfosterau/effect-auth@0.11.0

## 0.1.0

### Minor Changes

- d5e97bf: New package: BetterAuth as the backend for effect-auth's services. `BetterAuthSessions.lookup` resolves a request's session through `auth.api.getSession` and relays BetterAuth's `Set-Cookie` lines (for the SvelteKit `handle`); `sessionServiceLayer`, `usersLayer` and a read-only `IdentifierStore` implement the core's contracts over BetterAuth's internal adapter; `BetterAuthCredentials` wraps sign-up, sign-in and sign-out; `betterAuthHasher` verifies BetterAuth's scrypt hashes.

### Patch Changes

- Updated dependencies [4ce6b39]
  - @thomasfosterau/effect-auth@0.10.0
