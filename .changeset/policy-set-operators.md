---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": minor
---

Policy conditions gain the set operators `Condition.containsAll` and `Condition.containsAny` (Cedar's `containsAll` / `containsAny`), so "the principal holds every compartment on the resource" is one condition rather than one forbid per compartment. Both need two arrays and otherwise error, so they fail closed.

Read scopes now compile array checks. A binding declares an array attribute as `{ array: kind }`, and `contains`, `containsAll` and `containsAny` between it and a known set compile to the new `ReadScope.ArrayOp` predicate (`containsAll`, `containsAny`, `within`); `contains` of a scalar column in a known list compiles to equality with one of its values. `ReadScope.matches` reads array rows. `./sql`'s `readScopeWhere` renders array tests over JSON-array columns (`jsonb` `@>` on PostgreSQL, `json_each` on SQLite and D1), and effect-auth-drizzle adds `ReadScopeFilter.readScopeFilter`, which renders any compiled read scope for PostgreSQL, SQLite or MySQL.

Type changes for exhaustive consumers: `Condition.Condition`, `ReadScope.Predicate` and `ReadScope.AttributeKind` each gain a member, and `ReadScope.Row` admits arrays.
