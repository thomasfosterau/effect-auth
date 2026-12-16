---
"@thomasfosterau/effect-auth": minor
---

The effect-orm stores move into the core as two new entries, `@thomasfosterau/effect-auth/sql/pg` and `@thomasfosterau/effect-auth/sql/sqlite`, and the separate `@thomasfosterau/effect-auth-orm` package is gone (it was never published). Each entry has the `effect_auth_*` tables for its dialect as `Tables`, and the stores as namespaces (`SessionStore`, `UserStore`, `IdentifierStore`, `SingleTableIdentifierStore`, `EmailPasswordStore`, `UserServiceStore`, `ApiKeyStore`, `RateLimitStore`, `TokenStore`, `DeviceAuthorizationStore`), with `Database`, `Columns`, `Layers` and `TableNames`. The stores now take their tables or mapping explicitly: there is no default to the PostgreSQL tables. `@thomasfosterau/effect-orm`, `-pg` and `-sqlite` are optional peers of the core, needed only by these entries. `./sql` is unchanged.
