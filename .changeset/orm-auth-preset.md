---
"@thomasfosterau/effect-auth-orm": minor
---

Add `Preset`, the fixed `auth_*` tables as one effect-orm database with every store over them: `layer`, `clientLayer`, `migrate` (moves a database the core's `Sql.migrate` created first, then runs a dialect's effect-orm migrator), `purgeExpired`, `drop` and `tableNames`. Add `AdminUserStore`, so the preset covers every store the core's `Sql.layer` does, and export `EmailPasswordStore.writePassword`.
