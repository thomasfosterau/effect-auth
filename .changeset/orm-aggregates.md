---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-orm": minor
---

effect-auth-orm's `Preset` writes users, API keys and organizations through the core's `Auth.Domain` aggregates (new `Aggregates` module). Their `auth_*` tables gain a `version` column, which `Preset.migrate` adds; a database you move with migration files takes it from `FromSql.statements`, or from `FromSql.versionStatements` alone if it already moved. Pass `outbox` (`Aggregates.sqlOutboxLayer()`, say) to `Preset.layer` to record each write's domain events in its transaction. A write to a user, key or organization record that does not exist now fails with `AuthError` where it used to do nothing. The `effect_auth_*` tables and the stores over them are unchanged.

`Domain.Records.find` takes a list for any field, and `Records.erase` deletes by the same lookup in one statement.
