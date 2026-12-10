---
"@thomasfosterau/effect-auth": minor
---

Harden the OIDC provider.

**Breaking:** `OidcProviderConfig.requirePKCE` now defaults to `true`, so every client must send an `S256` `code_challenge` unless the config sets `requirePKCE: false` (native clients always need one). A `code_verifier` presented for a code issued without a challenge is refused with `invalid_grant`, closing the PKCE downgrade (RFC 9700 §4.8.2).

A replayed authorization code is refused and revokes every token the first exchange issued, refresh and access tokens alike (RFC 6749 §4.1.2), across instances.

`updateClient` validates `redirectUris` as `registerClient` does (non-empty, `https` or loopback `http`), and both refuse a redirect URI with a fragment. The HTTP payloads accept at most 32 redirect URIs (`MAX_REDIRECT_URIS`).

The consent redirect carries `redirect_uri` and, for a dynamically registered client, `dynamic_client=true`; a consent page should show the redirect host, since `client_name` is the client's own choice.

`DeviceAuthorizationService.layer` dies with `DeviceUserCodeConfigError` when `userCodeAlphabet` is not distinct characters from `A-Z0-9` or `userCodeLength` gives under 32 bits (`MIN_USER_CODE_BITS`).
