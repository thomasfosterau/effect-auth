---
"@thomasfosterau/effect-auth": minor
---

Under the `cnsa2` crypto profile, bearer tokens (session ids, reset, verification and magic links, one-time tokens, API keys, OIDC codes and tokens, device codes and OAuth states) are stored as SHA-384 digests, written `sha384:<hex>`. Each lookup tries the SHA-384 digest and then the SHA-256 one, so tokens issued before the switch keep working. Other profiles are unchanged. New `TokenHash` helpers: `tokenDigests`, `allTokenDigests`, `findByDigest`, `lookupByToken`, `locateByToken`, `atStoredDigest`, `storedDigest`, `digestMatches`, `tokenMatcher`, `digestSuite` and `sha256TokenHasher`. `SessionCookieCache.decodeSessionCacheCookie` accepts a list of session ids.
