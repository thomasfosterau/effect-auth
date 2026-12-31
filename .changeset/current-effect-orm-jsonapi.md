---
"@thomasfosterau/effect-auth": patch
"@thomasfosterau/effect-auth-orm": patch
"@thomasfosterau/effect-auth-alchemy-cloudflare": patch
"@thomasfosterau/effect-auth-alchemy-postgres": patch
---

Accept `@thomasfosterau/effect-jsonapi` 0.33 to 0.36, and `@thomasfosterau/effect-orm`, `-orm-pg` and `-orm-sqlite` 0.8 and 0.9, as peers. effect-auth-orm's `AnyDatabase` now type checks against effect-orm 0.8, which narrowed what a database may hold.
