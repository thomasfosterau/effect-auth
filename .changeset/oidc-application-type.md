---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider accepts `application_type` (`web` or `native`) in dynamic client registration and in Client ID Metadata Documents, and applies the matching redirect rules: a web client's redirect URIs are https on a host other than a loopback one, a native client's are loopback http, https or a reverse-domain private-use scheme (RFC 8252 §7). Without it, the existing rule stands.
