---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": minor
---

Add a Drizzle `DeviceAuthorizationStore`, so the RFC 8628 device grant runs on PostgreSQL, SQLite or MySQL. Each dialect gains a `deviceAuthorizations` table (`effect_auth_device_authorizations`, in `migrationStatements` too), and `defineDeviceAuthorizationTable` maps the store onto an application's own table. `settle` and `claimApproval` stay atomic without `RETURNING`: a read, then one conditional write whose affected-row count decides.

The core's `./testing` adds `deviceAuthorizationStoreConformance`, which checks that concurrent decisions land once, that a poll never undoes a decision, and that an approved request is claimed by exactly one caller.
