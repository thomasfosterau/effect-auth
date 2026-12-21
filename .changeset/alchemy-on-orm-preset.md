---
"@thomasfosterau/effect-auth-alchemy-cloudflare": minor
"@thomasfosterau/effect-auth-alchemy-postgres": minor
---

The stores and schema now come from effect-auth-orm's `auth_*` preset instead of the core's deprecated `/sql`. The first deploy of `AuthSchema` moves tables an earlier release created, keeping their rows, and from then on effect-orm's migrator applies changes and records them in `_effect_orm_schema`.

Breaking: `AuthSchema`'s `statements` attribute is now `migrations` (the number of recorded migrations); the D1 Action's input carries the preset's effect-orm snapshot (`schema`) instead of the DDL; `@thomasfosterau/effect-orm` and `-pg` (and `-sqlite` for D1) are new peers, and the `effect` peer floor rises to `^4.2.1`, effect-orm's. alchemy-postgres adds `layerOver(client)`, the stores over a `SqlClient` layer you already have, and `purgeExpired` takes the preset's purge options.
