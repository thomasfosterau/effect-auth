# @thomasfosterau/effect-auth-orm

`SessionStore`, `UserStore` and `IdentifierStore` (plus a single-table `IdentifierStore`), and `EmailPasswordStore` / `PasswordResetUserStore`, `UserServiceStore`, `ApiKeyStore`, `RateLimitStore`, the email-verification / password-reset token stores, `DeviceAuthorizationStore`, and the stores over the remaining `effect_auth_*` tables (`CoreTables.ts`: passkeys, OAuth, magic links, one-time codes, second factors, lockouts, organizations, dual authorization, audit, account activity) with the sign-up user stores, over [effect-orm](https://github.com/thomasfosterau/effect-orm) for PostgreSQL and SQLite. The counterpart of effect-auth-drizzle for applications whose schema is an effect-orm `Database`.

## Boundary

Archetype **Storage adapter** (`.fallowrc.json` zone `storage-adapters`, which may import `core` and `ladder`). Peers: `effect`, `@thomasfosterau/effect-orm` and `@thomasfosterau/effect-orm-pg` (`catalog:orm-peers`), and optionally `@thomasfosterau/effect-orm-sqlite`, which only the `./Sqlite` entry imports, and only through its `./Column` and `./Table` subpaths: its root loads its Node SQLite driver. Depends on `@thomasfosterau/effect-auth` through `workspace:^`. The package never opens a connection: the consumer hands over an effect-orm client through `Database.layer` / `layerEffect`, or an `Effect` resolving one per query (request-scoped clients on Workers).

## Invariants

- **One store implementation serves both dialects**, through effect-orm's builders over `AnyClient` (a client over any database whose tables the mapping names). Every write that decides a race reads its answer from `RETURNING`, which both dialects have: `touch`, `setVerified`, the token stores' `consume`, `claimApproval`, `settle`, `recordUse`, the identifier release and the rate-limit compare-and-sets.
- **Rows are decoded by the columns' codecs**; `rowsAs` only restores the row type the select's `AnyColumn`s lose, and `ColumnKey` checked at the mapping's call site that each column reads back as its field's type.
- **Reads go to the primary unless `replicaReads` is set**: a session written by one request must be readable by the next. A read right after a store's own write always takes `.primary()`.
- **Store contract**: a miss is `Option.none()`, a delete of a missing row is a no-op, a query failure (constraint violations included) is `AuthError` with the cause. The single-table store's refusals are `IdentifierRefusedError`, as in effect-auth-drizzle.
- **Transactions are few**: `SessionStore.createWithinLimit`, `DualAuthorizationStore`'s `create` and `addApproval`, and `OrganizationStores`' `deleteOrganization` and `deleteTeam`, through `internal.transaction`. `createWithinLimit` writes the user's `updated_at` back unchanged first (the row lock on PostgreSQL, the write lock on SQLite), lists, plans with core's `planSessionLimit`, evicts and inserts. Nested in an application's transaction it is a savepoint. None passes transaction options, which effect-orm refuses on a nested transaction.
- **The tables match effect-auth-drizzle's** column for column (`Pg.ts`, `Sqlite.ts`), so data written by either adapter reads back through the other. `Portable.ts` declares the same tables once in portable SQL under the core `./sql`'s `auth_*` names (epoch-millisecond `BIGINT` instants, `INTEGER` booleans, JSON `TEXT`), for PostgreSQL, SQLite and D1 alike; every store suite runs over it too (`testing/Engines.ts`). `CoreTables.ts` declares the rest once over a dialect's column kit; bytes (WebAuthn ids and keys) are base64url text, since D1 returns BLOBs as arrays.
- **The one effect-orm implementation of each store**: these stores stay in this package, and the core never depends on it (that would be a workspace cycle). The core's `./sql` is being replaced by them, not rewritten on effect-orm: its fixed `auth_*` tables move here as a preset, the Alchemy packages build on that, and `./sql` is deprecated. Never add a second effect-orm store to the core.

## Terms

- **Auth schema** — `Columns.defineSchema({ sessions, users, identifiers })`: the stores pointed at an application's own tables by column key; `fromTables` is the identity mapping over `Pg.tables` / `Sqlite.tables`.
- **Promoted attribute** — a user attribute kept as a column of its own, surfaced in `user.attributes` under its name; the column is the only authority for that key.
- **Single-table identifiers** — `SingleTableIdentifierStore`: one email per user, read from and written to the application's users row.
