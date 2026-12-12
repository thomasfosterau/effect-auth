---
"@thomasfosterau/effect-auth-argon2": patch
---

Depend on `@thomasfosterau/argon2` 0.2 at runtime and drop the copy of its 0.1.1 wasm the adapter embedded. The hasher now calls that package's `hash` and `verify`, which take the costs, salt and verify limits; hashes are unchanged byte for byte, and existing hashes keep verifying.
