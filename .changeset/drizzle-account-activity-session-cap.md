---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": minor
---

Drizzle stores for account hygiene and the per-user session cap:

- `AccountActivityStore` (`Drizzle.AccountActivityStore.layer(tables)`) keeps each user's last sign-in in the new `effect_auth_account_activity` table on PostgreSQL, SQLite and MySQL, so `AccountHygieneService` runs on drizzle. Run the new table's DDL from `migrationStatements`, or generate it with drizzle-kit.
- `SessionStore.createWithinLimit`, so `SessionConfig.maxSessionsPerUser` works over the drizzle session store. It runs in one `db.transaction` that first locks the user's row; a driver without transactions (D1, `mysql-proxy`) fails the call.
- `Testing.accountActivityStoreConformance`, the `AccountActivityStore` contract as a conformance suite.
