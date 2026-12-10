---
"@thomasfosterau/effect-auth": minor
---

Check pinned SAML IdP certificates when a connection is registered or rotated (OWASP SAML cheat sheet). `SsoService.registerSamlProvider` and `updateProvider` now refuse an `idpCertificates` entry that does not parse as a PEM certificate, PEM public key or bare base64 certificate, an RSA key under 2048 bits, and a CA certificate. They log a warning for a certificate whose `keyUsage` lacks `digitalSignature` or whose `notAfter` is past or within 30 days. `Sso.samlCertificateWarnings` lists those warnings, and the `sso-providers` resource carries them as `certificateWarnings` on a SAML connection. Verification is unchanged: a pinned key is trusted as pinned, and existing connections keep working.
