---
"@thomasfosterau/effect-auth": patch
---

`normalizeDomain` and `normalizeEmail` are idempotent: a domain with a capital the URL parser refuses (Georgian `Ⴀ` to `Ⴥ`) now converts to punycode like its lower-case spelling, instead of being kept as lower-case Unicode. An identifier already stored in that Unicode form no longer matches, so re-normalize any such rows.
