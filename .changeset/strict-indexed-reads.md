---
"@thomasfosterau/effect-auth": patch
"@thomasfosterau/effect-auth-drizzle": patch
---

Reject malformed indexed reads, including empty DER object identifiers and unknown Drizzle promoted-column mappings, instead of silently substituting fallback values. Also reject OIDC id_tokens exactly at their `exp` boundary.
