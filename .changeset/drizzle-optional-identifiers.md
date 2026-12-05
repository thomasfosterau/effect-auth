---
"@thomasfosterau/effect-auth-drizzle": minor
---

`defineSchema` no longer needs an `identifiers` mapping. An application whose `users` row holds the login address (`SingleTableIdentifierStore`) leaves it out and maps only sessions and users. The drizzle `IdentifierStore`, and so `Layers.layer` and `Requests`, dies at layer build with a `SchemaMappingError` over a mapping without one.

**Breaking** for code that reads a resolved schema: `AuthSchema.identifiers` is now an `Option<IdentifierSchema>`.
