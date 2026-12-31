# Storage on Drizzle

The detail of `@thomasfosterau/effect-auth-drizzle`: the drizzle-orm versions it supports, its layers and dialects, batched reads, the schema and migrations, adopting existing tables, and the stores beyond sign-in. Install it as its [README](https://github.com/thomasfosterau/effect-auth/blob/trunk/packages/drizzle/README.md) shows.

## drizzle-orm versions

The drizzle-orm 1.0 line is supported, from `1.0.0-rc.5` (the release
candidate that ships drizzle's Effect drivers; its commit-suffixed builds such
as `1.0.0-rc.5-ab785fc` are in range too) through 1.x. The published
declarations are built against it, so the tables, rows and `databaseLayer`
type-check in a 1.0 application. The `0.44`/`0.45` line is not supported since
0.3.0: its column types differ from 1.0's, so no one set of declarations serves
both. Hand a driver its client as `drizzle({ client })`: 1.0 reads any argument
that is not a string as a config, so `drizzle(pool)` ignores `pool` and opens a
default connection of its own. On 1.0, `drizzle-orm/mysql-proxy` decodes nothing itself
(drizzle moved decoding into each driver's codecs), so a proxy that returns
mysql2's wire values must pass mysql2's codecs as `codecs` for the stores to
read `Date`s and booleans.

## Layers and stores

`Drizzle.Database.databaseLayer(db)` accepts any drizzle PostgreSQL, SQLite or MySQL
handle, including a transaction handle. `Drizzle.Layers.layer(tables)` takes the tables
for the matching dialect — it defaults to the PostgreSQL ones:

```ts
Drizzle.Layers.layer(); //                     ← Pg.tables
Drizzle.Layers.layer(Drizzle.Sqlite.tables);
Drizzle.Layers.layer(Drizzle.MySql.tables);
```

Individual stores are available too, all with the same shape — one namespace per
store, each exporting `make` and `layer`, so you can reach for exactly the one
you need:

```ts
Drizzle.SessionStore.layer(); //    Layer<SessionStore, never, DrizzleDatabase>
Drizzle.UserStore.layer(); //       Layer<UserStore, never, DrizzleDatabase>
Drizzle.IdentifierStore.layer(); // Layer<IdentifierStore, never, DrizzleDatabase>
```

The stores beyond sign-in have layers of their own, described in
[Sign-up, user management, API keys, rate limits and tokens](#sign-up-user-management-api-keys-rate-limits-and-tokens).

…as are the underlying `Effect`s, if you would rather assemble the store objects
yourself: `Drizzle.SessionStore.make()`, `Drizzle.UserStore.make()`,
`Drizzle.IdentifierStore.make()`. Every one of them takes the same optional
`tables` argument.

## Dialects

One store implementation serves all three dialects. The fragment of drizzle's
query builder the stores use — `insert().values()`,
`select().from().where().limit()/.orderBy()`, `update().set().where()`,
`delete().where()`, each terminated by `.execute()` — is spelled identically by
`PgAsyncDatabase`, `SQLiteAsyncDatabase` and `MySqlAsyncDatabase`, so `AuthDatabase`
describes exactly that fragment and nothing more. Row and insert types are still
derived from whichever table you pass; there is no `any` in the public surface.

Two consequences worth knowing:

- **No `RETURNING`.** MySQL has no `RETURNING` clause, so
  `IdentifierStore.setVerified` issues an `UPDATE` and then re-reads the row —
  two statements on every dialect rather than a per-dialect branch.
- **Pair the handle with its own tables.** `databaseLayer(db)` and
  `layer(tables)` are separate layers, so nothing stops you handing a
  PostgreSQL handle the SQLite tables. Don't.

| Dialect        | Tables           | Instants             | Attribute bags     | Booleans      |
| -------------- | ---------------- | -------------------- | ------------------ | ------------- |
| **PostgreSQL** | `Drizzle.Pg`     | `timestamptz`        | `jsonb`            | `boolean`     |
| **SQLite**     | `Drizzle.Sqlite` | `integer` (epoch ms) | `text` (JSON mode) | `integer` 0/1 |
| **MySQL**      | `Drizzle.MySql`  | `datetime(3)`        | `json`             | `tinyint` 0/1 |

Column names are identical across the three, and every one of them round-trips
to the same TypeScript values: `string`, `Date`, `Auth.Types.JsonObject`,
`boolean`. MySQL uses `varchar(255)` where the others use `text`, because InnoDB
cannot index a `TEXT` column without a prefix length and the `(type, value)`
unique index has to be indexable.

### MySQL: identifier values compare byte for byte

MySQL compares a `VARCHAR` under its collation, and the server default
(`utf8mb4_0900_ai_ci` on MySQL 8) is case-, accent- and width-insensitive: a
lookup of `bob@exämple.com` finds `bob@example.com`'s row. A password reset or
magic link requested for a look-alike address on a domain an attacker holds
would then resolve the victim's account. PostgreSQL and SQLite compare
bytes and are not affected.

So `MySql.tables.identifiers.value` is
`VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin` (exported as
`MySql.identifierCollation`), in the drizzle table and in `migrationSql`, and the
`(type, value)` unique key is binary with it. Any column of your own that the
stores look identifiers up in needs the same collation: the single-table
store's `users.email`, or the value column of a table you map through
`defineSchema`. Declare it with `MySql.binaryVarchar`:

```ts
import { boolean, mysqlTable, varchar } from "drizzle-orm/mysql-core";
import * as Drizzle from "@thomasfosterau/effect-auth-drizzle";

const appUsers = mysqlTable("users", {
  id: varchar("id", { length: 255 }).primaryKey(),
  // varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin
  email: Drizzle.MySql.binaryVarchar("email", { length: 255 }).unique(),
  emailVerified: boolean("email_verified").notNull().default(false),
});
```

(`varchar("email", { length: 255 }).collate("utf8mb4_bin")` declares the same
column.) `utf8mb4_bin`
treats trailing spaces as insignificant, which never matters here: core trims
the addresses and usernames it stores. Core also never acts on a record whose
value differs from the one it looked up (`Auth.Identifier.lookupIdentifier`), so a
store that compares loosely fails closed (a look-alike reads as unknown)
rather than resolving another account.

The organization tables get the same collation on the columns the stores look
up by: an invitation's `email` and `role`, a member's `role` and
`previous_role`, an organization's `default_role`, a custom role's `role` and a
domain claim's `domain`. Under the default collation, `GET /invitations` could
list an invitation addressed to `josé@…` to the holder of `jose@…`, and a custom
role named `Owner` could stand in for `owner`; core now drops any invitation or
role the store returns for a value other than the one it asked for. Tables
created by an earlier `migrationSql` keep their old collation, since every
statement is `CREATE TABLE IF NOT EXISTS`: convert each of those columns with
`ALTER TABLE … MODIFY <column> VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin`
(keeping its `NOT NULL`).

### Support status

| Dialect        | Status                                                          |
| -------------- | --------------------------------------------------------------- |
| **PostgreSQL** | Covered end-to-end by the PGlite suites (the reference dialect) |
| **SQLite**     | Covered end-to-end by a `better-sqlite3` suite                  |
| **MySQL**      | No server available to the test suite — see below               |

MySQL is exercised through `drizzle-orm/mysql-proxy`, a genuine `MySqlAsyncDatabase`
that compiles the store's calls to real MySQL SQL and hands the statement to a
callback rather than a socket. The suite asserts the statements and bound
parameters a server would receive, and the rows the store maps back out of the
driver's wire shape, plus type-level checks that MySQL's tables and rows are
interchangeable with PostgreSQL's. What it cannot check is the server's own
behaviour — that a duplicate `(type, value)` really is rejected, for instance;
the PostgreSQL and SQLite suites cover the store's reaction to that on engines
that are available.

## Batched reads: the `Request` interface

The stores above implement effect-auth's service contracts: one call, one
query. That is the right shape for the auth flows themselves, which read one
session or one user at a time.

Application code often has the opposite shape — a page that resolves twenty
users, or a list that asks "does this identifier exist?" once per row. For
that, the same four read paths are also exposed as Effect `Request`s backed by
`RequestResolver`s, so concurrent lookups collapse into a single
`WHERE ... IN (...)` query:

```ts
import { Effect, Layer } from "effect";
import * as Drizzle from "@thomasfosterau/effect-auth-drizzle";

const requests = Drizzle.Requests.layer().pipe(Layer.provide(Drizzle.Database.databaseLayer(db)));

const program = Effect.forEach(userIds, Drizzle.Requests.getUser, { concurrency: "unbounded" });
//    ^ one SELECT ... WHERE id IN (...), however many ids

export const users = program.pipe(Effect.provide(requests));
```

| Constructor                                  | Request                 | Resolves to                 |
| -------------------------------------------- | ----------------------- | --------------------------- |
| `Requests.getSession(id)`                    | `GetSession`            | `Option<Session>`           |
| `Requests.getUser(id)`                       | `GetUser`               | `Option<User>`              |
| `Requests.getIdentifierByValue(type, value)` | `GetIdentifierByValue`  | `Option<Identifier>`        |
| `Requests.listIdentifiersByUser(userId)`     | `ListIdentifiersByUser` | `ReadonlyArray<Identifier>` |

Each returns an `Effect<…, AuthError, AuthRequests>`; provide
`Drizzle.Requests.layer()` (on top of a `DrizzleDatabase` layer) to satisfy it.

What the resolvers do inside a batch:

- **De-duplicate.** Twenty concurrent `getUser("u1")` are one row read, not
  twenty.
- **Coalesce.** Different ids in the same batch become one
  `WHERE id IN (...)`.
- **Group composite keys.** `(type, value)` pairs are grouped by type and
  `OR`-ed together — still one round trip when a batch mixes emails, usernames
  and phone numbers.
- **Keep the store semantics.** A miss is `None`, a user with no identifiers is
  `[]`, `listIdentifiersByUser` stays ordered by `createdAt` ascending, and
  driver failures are the same `AuthError`.

### Which one do I use?

- **The stores** (`layer()`, `SessionStore.layer()`, …) whenever effect-auth
  itself is doing the reading. They are the `SessionStore` / `UserStore` /
  `IdentifierStore` contracts, and **the contracts still use the direct
  implementations** — providing `Requests.layer()` does not change how
  effect-auth reads. Auth decisions want the freshest possible row and a
  predictable single query, not a batch window.
- **The `Request` interface** (`Requests.layer()`, `Requests.getUser`, …) for
  application-side reads, where the same lookup fans out across a request
  handler, a resolver graph, or a page render.

The two are independent layers: provide either, or both.

Two caveats. Effect batches per **resolver instance**, so the resolvers must be
shared — that is what `Requests.layer()` is for; building resolvers per call
site (via `SessionStore.makeResolver()` and friends) batches nothing. And there
is no cache by default: results live only for the batch window. Wrap a resolver
with `RequestResolver.withCache` if you want request-level memoization,
remembering that a cached auth read is a stale auth read.

## Effect drivers, request-scoped pools and transactions

Drizzle's Effect drivers (`drizzle-orm/effect-postgres` and its siblings, drizzle
`1.0`) build queries that _are_ `Effect`s. Bind one with `effectDatabaseLayer`
and the stores run its queries directly — there is no Promise boundary anywhere
between `Auth.SessionStore.SessionStore` and the database.

**On Cloudflare Workers, a pool's sockets are pinned to the request that opened
them**: a pool shared across requests deadlocks every later request, so each
request has to bring its own. Both `databaseLayer` and `effectDatabaseLayer`
therefore accept an `Effect` that yields the handle, not only a handle. The
`Effect` is run once per query, in the calling fiber, so a handle the
application keeps in a `Context.Reference` (or any per-request service) follows
the request that set it — the request scope _is_ the Effect context, and no
`AsyncLocalStorage` is needed. Passing a plain handle pins it for the life of
the layer, which is right for a long-lived server and wrong on Workers.

**Transactions compose the same way.** (`SessionStore.createWithinLimit` is the
one store method that opens a transaction of its own, nested as a savepoint in
yours.) Inside an application's own
`db.transaction((tx) => …)` on an Effect driver, every store call — the direct
methods and the batched `Requests` alike — runs on the transaction's fiber, so
`@effect/sql` picks the transaction's connection for it: the stores see the
transaction's uncommitted writes and commit or roll back with it.
`Transaction.test.ts` pins this per query. (A Promise-bridged adapter has to
capture and re-provide the transaction fiber's services by hand to get the same
property; these stores need nothing of the kind because they never leave the
caller's fiber.)

## Schema

Each dialect namespace exports `sessionsTable`, `usersTable` and
`identifiersTable` — ordinary drizzle schema objects. Re-export them from your
`schema.ts` and `drizzle-kit` will generate migrations for them alongside your
own tables:

```ts
import { Pg } from "@thomasfosterau/effect-auth-drizzle";

export const { sessionsTable, usersTable, identifiersTable } = Pg;
```

Note what is **not** in `effect_auth_users`: there are no `email` or
`email_verified` columns. Since effect-auth's surrogate-key migration, login
handles live exclusively in `effect_auth_identifiers`, so a user may hold
several emails, a username and a phone number, or none at all (passkey-only,
anonymous, or agent users).

`effect_auth_identifiers` is unique on `(type, value)`. That index _is_ the
claim mechanism behind `Auth.Identifier.claimIdentifier`. For an application whose users
table holds the email itself, see
[Single-table identifiers](#single-table-identifiers-opt-in).

### Custom table names

`defineTables` builds the same tables under names you choose; every
factory takes the result:

```ts
const tables = Drizzle.Pg.defineTables({ sessions: "app_sessions" });

const stores = Drizzle.Layers.layer(tables).pipe(Layer.provide(Drizzle.Database.databaseLayer(db)));
```

Omitted names keep their `effect_auth_*` defaults, and `Sqlite.defineTables` /
`MySql.defineTables` take exactly the same argument.

### SQL migration

If you do not run `drizzle-kit`, the equivalent DDL is exported as data:
`migrationStatements(names?)` returns one statement per entry (safe to replay on
every deploy), and `migrationSql(names?)` joins them into a single script — once
per dialect. Verbatim, under the default names:

```sql
-- Drizzle.Pg.migrationSql()
CREATE TABLE IF NOT EXISTS effect_auth_users (
  id TEXT PRIMARY KEY,
  name TEXT,
  image TEXT,
  password_hash TEXT,
  attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS effect_auth_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  last_activity_at TIMESTAMPTZ NOT NULL,
  attributes JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS effect_auth_sessions_user_id_idx ON effect_auth_sessions (user_id);

CREATE TABLE IF NOT EXISTS effect_auth_identifiers (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  verified BOOLEAN NOT NULL DEFAULT FALSE,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS effect_auth_identifiers_type_value_key ON effect_auth_identifiers (type, value);

CREATE INDEX IF NOT EXISTS effect_auth_identifiers_user_id_idx ON effect_auth_identifiers (user_id);

CREATE TABLE IF NOT EXISTS effect_auth_api_keys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  name TEXT,
  prefix TEXT,
  start TEXT NOT NULL,
  key_hash TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ,
  permissions JSONB,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  remaining INTEGER,
  refill_amount INTEGER,
  refill_interval BIGINT,
  refill_max INTEGER,
  last_refill_at TIMESTAMPTZ,
  rate_limit_max_requests INTEGER,
  rate_limit_window_ms BIGINT,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS effect_auth_api_keys_key_hash_key ON effect_auth_api_keys (key_hash);

CREATE INDEX IF NOT EXISTS effect_auth_api_keys_user_id_idx ON effect_auth_api_keys (user_id);

CREATE TABLE IF NOT EXISTS effect_auth_rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at TIMESTAMPTZ NOT NULL,
  blocked_until TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS effect_auth_tokens (
  token TEXT PRIMARY KEY,
  purpose TEXT NOT NULL,
  user_id TEXT NOT NULL,
  email TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS effect_auth_tokens_purpose_user_id_idx ON effect_auth_tokens (purpose, user_id);
```

```sql
-- Drizzle.Sqlite.migrationSql() — the same twelve statements, SQLite's types
CREATE TABLE IF NOT EXISTS effect_auth_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  last_activity_at INTEGER NOT NULL,
  attributes TEXT NOT NULL DEFAULT '{}'
);
```

```sql
-- Drizzle.MySql.migrationSql() — one statement per table: MySQL has no
-- CREATE INDEX IF NOT EXISTS, so the indexes are declared inline
CREATE TABLE IF NOT EXISTS effect_auth_identifiers (
  id VARCHAR(255) NOT NULL PRIMARY KEY,
  user_id VARCHAR(255) NOT NULL,
  type VARCHAR(32) NOT NULL,
  value VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  verified TINYINT NOT NULL DEFAULT 0,
  verified_at DATETIME(3),
  created_at DATETIME(3) NOT NULL,
  UNIQUE KEY effect_auth_identifiers_type_value_key (type, value),
  KEY effect_auth_identifiers_user_id_idx (user_id)
);
```

## Adopting an existing schema: `defineSchema`

`Pg.defineTables` renames the three tables but keeps this package's columns. An application adopting effect-auth in place, whose `users` table already has its own column names, `uuid` keys and foreign keys pointing at it, maps the stores onto its tables instead. `defineSchema` pairs each table with the column that holds each field the store needs, and `layer(schema)` (or any store's `layer(schema)`) runs the same queries over it:

```ts
import { Layer } from "effect";
import { jsonb, pgTable, text, timestamp, uuid } from "drizzle-orm/pg-core";
import * as Drizzle from "@thomasfosterau/effect-auth-drizzle";
import type * as Auth from "@thomasfosterau/effect-auth";

const appUsers = pgTable("users", {
  userId: uuid("id").primaryKey(),
  displayName: text("display_name"),
  avatarUrl: text("avatar_url"),
  meta: jsonb("meta").$type<Auth.Types.JsonObject>().notNull().default({}),
  role: text("role").notNull().default("user"),
  created: timestamp("created_at", { withTimezone: true }).notNull(),
  updated: timestamp("updated_at", { withTimezone: true }).notNull(),
});

const schema = Drizzle.Columns.defineSchema({
  // This package's own sessions table, mapped one to one.
  sessions: {
    table: Drizzle.Pg.sessionsTable,
    columns: {
      id: "id",
      userId: "userId",
      expiresAt: "expiresAt",
      createdAt: "createdAt",
      lastActivityAt: "lastActivityAt",
      attributes: "attributes",
    },
  },
  users: {
    table: appUsers,
    columns: {
      id: "userId",
      name: "displayName",
      image: "avatarUrl",
      attributes: "meta",
      createdAt: "created",
      updatedAt: "updated",
    },
    // A real column surfaced as `user.attributes.role`.
    promoted: { role: "role" },
  },
  identifiers: {
    table: Drizzle.Pg.identifiersTable,
    columns: {
      id: "id",
      userId: "userId",
      type: "type",
      value: "value",
      verified: "verified",
      verifiedAt: "verifiedAt",
      createdAt: "createdAt",
    },
  },
});

export const stores = (db: Parameters<typeof Drizzle.Database.databaseLayer>[0]) =>
  Drizzle.Layers.layer(schema).pipe(Layer.provide(Drizzle.Database.databaseLayer(db)));
```

The mapping is checked at compile time: naming a column whose selected type is not what the store needs (a `text` column for `expiresAt`, a nullable one for `id`) is a type error. What the mapping cannot check is on you: attribute bags must read back as objects (`jsonb().$type<Auth.Types.JsonObject>()`), extra `NOT NULL` columns need database defaults, and the identifiers table must stay unique on `(type, value)`, compared byte for byte (on MySQL, declare `value` with `Drizzle.MySql.binaryVarchar`). A **promoted** attribute is the sole authority for its key: the store presents the column's value in `user.attributes`, ignores the same key in the bag, and leaves the key out when the column is `NULL`. A users table whose attributes are all promoted may omit `attributes`.

## Authorization helpers

Two renderings of core's authorization kernel into drizzle, so the database agrees with the policy.

`ladderCheck(column, ladder)` is the body of a `CHECK` constraint allowing exactly the rungs of an `Auth.Ladder`, inlined as literals, so growing the ladder changes the generated DDL and a migration-drift check catches it:

```ts
import { check, pgTable, text } from "drizzle-orm/pg-core";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Drizzle from "@thomasfosterau/effect-auth-drizzle";

const Roles = Auth.Ladder.make(["user", "contributor", "moderator", "admin"]);

export const users = pgTable(
  "users",
  { id: text("id").primaryKey(), role: text("role").notNull().default("user") },
  (table) => [check("users_role_valid", Drizzle.LadderCheck.ladderCheck(table.role, Roles))],
);
```

`ownedListFilter(columns)(scope)` renders an `Auth.OwnedAccess` read scope (`yield* owned.readScope`) as a `WHERE` over an owned table's `owner` and `visibility` columns and its optional `draft`, `unapproved` and `group` columns. It is `undefined` for the `all` scope and published public rows for `public`. For a signed-in member, it is their own rows (drafts and unapproved rows included), plus public rows, plus published followers-only rows of owners they follow, plus published `group` rows of groups they belong to. A published row is neither a draft nor unapproved. Map a moderation state to `unapproved` as an expression (anything but the approved state). Without a `group` column, a `group` row lists only for its owner. `isFollowerLayer({ isFollower, followingQuery })` and `isMemberLayer({ isMember, groupsQuery })` provide `Auth.OwnedAccess.IsFollower` and `IsMember` over your follow and membership tables. The follow and group sets reach the `WHERE` as `IN (SELECT …)` subqueries, never materialised lists. The test suite runs the filter, the kernel's per-row `canView` and `ReadScope.compile` over the owned policies across one corpus in Postgres, and requires all three to agree on every row.

`ReadScopeFilter.readScopeFilter({ dialect, columns, sets })(scope)` renders any read scope `Auth.ReadScope.compile` produces (`dialect` is `"pg"`, `"sqlite"` or `"mysql"`), arrays included: a column an array attribute names holds a JSON array, tested with `jsonb` `@>` on PostgreSQL, `json_each` on SQLite and `JSON_CONTAINS` / `JSON_OVERLAPS` on MySQL (8.0.17 or later). It is `undefined` for `AllowAll`, and a scope reading a column the binding lacks lists nothing. The [authorization guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/authorization.md#clearance-compartments-and-releasability) models clearance, compartments and releasability with it.

## Single-table identifiers (opt-in)

The default `IdentifierStore` keeps identifiers in `effect_auth_identifiers`, so
a user may hold several emails, a username and a phone number. An application
whose `users` table already carries the login address, as `email` and
`email_verified` columns on the row, can use `SingleTableIdentifierStore`
instead. It reads and writes that row directly, so there is no identifiers table
to migrate onto.

The trade-off is that a user has **one identifier, and it is an email**. The
store does not hold a second address, a username or a phone number, and refuses
them with an `IdentifierRefusedError` rather than dropping the write.

```ts
import { Layer } from "effect";
import * as Drizzle from "@thomasfosterau/effect-auth-drizzle";

// The application's own table: a unique email, nullable or NOT NULL.
const users = Drizzle.SingleTableIdentifierStore.defineUsers({
  table: appUsers,
  columns: {
    id: "userId",
    email: "email",
    emailVerified: "emailVerified",
    emailVerifiedAt: "emailVerifiedAt", // optional; see below
    createdAt: "createdAt",
  },
});

const identifiers = Drizzle.SingleTableIdentifierStore.layer(users).pipe(
  Layer.provide(Drizzle.Database.databaseLayer(db)),
);
```

Column names are the table object's keys, as in `defineSchema`. The store is not
part of `Drizzle.Layers.layer()`, so choosing it is an explicit provide.

The other stores still take a `defineSchema` mapping for sessions and users.
Leave its `identifiers` entry out: with no identifiers table to name, provide
`SessionStore.layer(schema)` and `UserStore.layer(schema)` (and the sign-up and
user-management stores) beside this one rather than `Layers.layer(schema)`.
The drizzle `IdentifierStore`, and with it `Layers.layer` and the batched
`Requests`, dies at layer build with a `SchemaMappingError` over such a mapping.

### What the table has to satisfy

- **`email` has a unique index.** The index is the only thing that stops two
  users holding one address; the store does not check it. Without it, two users
  can own one address and `getByValue`'s `LIMIT 1` picks one. Create it per
  dialect:

  ```sql
  -- PostgreSQL
  CREATE UNIQUE INDEX app_users_email_key ON app_users (email);

  -- SQLite
  CREATE UNIQUE INDEX app_users_email_key ON app_users (email);

  -- MySQL: the column must be VARCHAR(n), not TEXT, to be indexed
  CREATE UNIQUE INDEX app_users_email_key ON app_users (email);
  ```

  A unique index admits several `NULL`s on all three dialects, so a nullable
  `email` is fine with it.

- **On MySQL, `email` has a binary collation** (`utf8mb4_bin`; declare it with
  `Drizzle.MySql.binaryVarchar`). Under the default case- and
  accent-insensitive collation a look-alike address finds another user's row
  ([MySQL: identifier values compare byte for byte](#mysql-identifier-values-compare-byte-for-byte)).

- **`email` is nullable or `NOT NULL`.** The store detects which from the column
  when you call `defineUsers`. See [Nullable or NOT NULL](#nullable-or-not-null-email).
- **`email_verified` is a non-null boolean.**
- **`email_verified_at`, if you map it, is a nullable timestamp.**
- **Your user writer inserts the row.** The store never inserts a user. Core
  passes the address a user signs up with to your `createUser` as
  `input.identifier`; write it into the row on insert (see
  [Sign-up](#sign-up-the-address-at-creation)), or, on a nullable column, leave
  it out and the claim that follows writes it. Report `created: true` only for
  a row this call inserted.

Nothing else on the row is written, including `updated_at`.

### Nullable or NOT NULL email

The store reads the column's `NOT NULL` setting, so both shapes work without any
option:

- **Nullable** (the usual case). Deleting an address writes `NULL` to `email`
  and `false` to `email_verified`, and the row stays. Account deletion clears the
  address and then deletes the row. An address can be claimed again once it is
  cleared.
- **`NOT NULL`.** The store never writes `NULL`, so an address cannot be removed
  from the row while the row exists:
  - Deleting a user's address by identifier is refused with an `AuthError`,
    and the address stays.
  - `deleteByUser` does nothing. Account deletion deletes the user row right
    after it, and the address goes with the row, so account deletion works. An
    application that calls `deleteByUser` and keeps the row keeps the address.
    This departs from the `IdentifierStore` contract, which says `deleteByUser`
    deletes all of a user's identifiers. It relies on your user writer
    hard-deleting the row. A soft-delete writer, one that keeps the row and marks
    it deleted, leaves the address claimed, so no one else can register it.
  - Sign-up works when your user writer inserts the row with the address core
    passes it (see [Sign-up](#sign-up-the-address-at-creation)). A writer that
    leaves the address out cannot insert the row: the database refuses it, and
    sign-up fails with an `AuthError`.
  - Email change works: core's confirmation goes through `replace`, which
    rewrites the address in one `UPDATE` and never writes `NULL`.
  - A user whose row holds an address cannot be given a second one, which is
    the same refusal as on a nullable column.

  Every user row holds an address, so a flow that creates a user without one
  (anonymous sign-in, phone OTP sign-up) cannot run on a `NOT NULL` column.

### Sign-up: the address at creation

Core flows that create a user for a known address (email and password sign-up,
magic link, email OTP, OAuth, SSO and Google One Tap first sign-in, SCIM and
admin creation) pass it to the store's `createUser` as `input.identifier`: its
`type`, normalised `value`, `verified` flag and, when verified, `verifiedAt`.
Your writer puts it on the row it inserts, and the claim that follows finds the
address already there and writes nothing more.

`createUser` resolves to `{ user, created }`. `created` is `true` only when this
call inserted the user. Core treats an address already on the row as the new
user's own only when `created` is `true`. A writer that finds or creates on the
address, and returns a user who already existed, must report `created: false`;
sign-up then fails as the address being in use (`EmailInUseError` for email and
password sign-up, or, with `antiEnumeration`, the same no-session answer as any
duplicate) and writes nothing to that user, so it cannot set a password
on, link an account to, or verify someone else's account.

When the user already exists, the writer must not modify that row. Core sees
`created` only after the write, so `onConflictDoUpdate` has already copied the
caller's fields onto someone else's account. Use a plain `INSERT`, as below,
and let the unique index on `email` fail (the writer fails with `AuthError`;
core then reports the address in use when it finds it held), or
`onConflictDoNothing()` followed by a select of the existing row, reported as
`created: false`. If that select finds no row (for example under a REPEATABLE READ snapshot that predates the conflicting insert), fail with `AuthError` rather than return an invented user. Never `onConflictDoUpdate`. A plain `INSERT`
always reports `true`.

On a `NOT NULL` `email` column the row can't be inserted without the address,
so the writer fails when there is none:

```ts
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { SecureRandom } from "effect/crypto";
import * as Auth from "@thomasfosterau/effect-auth";

// `email` NOT NULL: the row can't be inserted without the address.
const createUser: (typeof Auth.Email.EmailPasswordStore.Service)["createUser"] = (input) =>
  Effect.gen(function* () {
    const email = input.identifier;
    if (email?.type !== "email") {
      return yield* new Auth.Errors.AuthError({ message: "A user needs an email address" });
    }
    const id = SecureRandom.uuidV4Unsafe();
    const now = yield* DateTime.now;
    const stamp = DateTime.toDateUtc(now);
    yield* Effect.tryPromise({
      try: () =>
        db.insert(appUsers).values({
          userId: id,
          name: input.name ?? null,
          email: email.value,
          emailVerified: email.verified,
          emailVerifiedAt: Option.getOrNull(
            Option.map(Option.fromUndefinedOr(email.verifiedAt), DateTime.toDateUtc),
          ), // only if the table maps it
          createdAt: stamp,
          updatedAt: stamp,
        }),
      catch: (cause) => new Auth.Errors.AuthError({ message: "insert into users failed", cause }),
    });

    // A plain INSERT: when it succeeds, this call created the user.
    const user = {
      id,
      ...(input.name !== undefined && { name: input.name }),
      createdAt: now,
      updatedAt: now,
      attributes: {},
    };
    return { user, created: true };
  });
```

On a nullable column the writer can insert the row without an address, and the
claim that follows writes it:

```ts
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { SecureRandom } from "effect/crypto";
import * as Auth from "@thomasfosterau/effect-auth";

// `email` nullable: a user created without an address gets `NULL`.
const createUser: (typeof Auth.Email.EmailPasswordStore.Service)["createUser"] = (input) =>
  Effect.gen(function* () {
    const email = input.identifier?.type === "email" ? input.identifier : undefined;
    const id = SecureRandom.uuidV4Unsafe();
    const now = yield* DateTime.now;
    const stamp = DateTime.toDateUtc(now);
    yield* Effect.tryPromise({
      try: () =>
        db.insert(appUsers).values({
          userId: id,
          name: input.name ?? null,
          email: email?.value ?? null,
          emailVerified: email?.verified ?? false,
          emailVerifiedAt: Option.getOrNull(
            Option.map(Option.fromUndefinedOr(email?.verifiedAt), DateTime.toDateUtc),
          ), // only if the table maps it
          createdAt: stamp,
          updatedAt: stamp,
        }),
      catch: (cause) => new Auth.Errors.AuthError({ message: "insert into users failed", cause }),
    });

    // A plain INSERT: when it succeeds, this call created the user.
    const user = {
      id,
      ...(input.name !== undefined && { name: input.name }),
      createdAt: now,
      updatedAt: now,
      attributes: {},
    };
    return { user, created: true };
  });
```

Drop `emailVerifiedAt` from the insert if your table doesn't map it. The users
table's unique index decides a race between two sign-ups for one address: the
losing insert fails, and core reports it as the address being in use, as it
does when the claim loses on a store with an identifiers table. If the writer
stores the address but not its `verified` flag, the claim marks the row verified
when the flow asked for a verified address.

### `verifiedAt`: mapped or not

`verifiedAt` is stored only when you map `emailVerifiedAt`. When it is mapped:

- `setVerified(id, verifiedAt)` stores the timestamp in that column, and reads
  report it as the identifier's `verifiedAt`.
- A claim that carries a `verifiedAt` stores it too.
- Deleting the address clears the column.

When it is not mapped, `verifiedAt` isn't stored: the argument is dropped, and no
read reports one. The `verified` flag is always stored, in `email_verified`.

### How each field maps

| `Identifier` field | Stored in                                                                 |
| ------------------ | ------------------------------------------------------------------------- |
| `id`, `userId`     | the user's id; an email identifier's id is its user's id                  |
| `type`             | always `"email"`                                                          |
| `value`            | `email`                                                                   |
| `verified`         | `email_verified`                                                          |
| `verifiedAt`       | `email_verified_at`, when mapped; otherwise not stored, so never reported |
| `createdAt`        | the user row's creation time                                              |

A user whose `email` is `NULL` holds no identifier.

### Method behaviour

- `getByValue` looks up `email`. Any other type returns `None`.
- `create` refuses a type other than `email`, and a user that already holds an
  address, with `IdentifierRefusedError`; a user with no row is an `AuthError`. A duplicate address owned by another user
  fails through the unique index as `AuthError`, which `claimIdentifier` reports
  as `IdentifierTakenError`, as it does for the default store.
- `replace` rewrites the row's address in one statement,
  `UPDATE … SET email = <new>, email_verified = <new flag>[, email_verified_at = <new time>] WHERE id = <user> AND email = <old>`,
  then reads the row back. The guard on the old address means a stale call
  writes nothing and resolves to `None`. An address another user holds fails
  through the unique index as `AuthError`, which `replaceIdentifier` reports as
  `IdentifierTakenError`, and the row keeps its address. The identifier keeps
  the user's id and the row's creation time. It works on nullable and `NOT NULL`
  columns alike.
- `delete` and `deleteByUser` follow the column's nullability, described above.

### Email change

Core's `AccountManagement.confirmEmailChange` changes the address through
`IdentifierStore.replace`, so it works on this store, on nullable and `NOT NULL`
columns. The row holds the new address, verified, and the confirm token is
consumed. If another user takes the new address first, the confirmation fails
with `AccountTokenError` ("Email already in use") and the row keeps the previous
address.

### Flows this store does not support

- **Batched reads.** `Requests.getIdentifierByValue` and
  `Requests.listIdentifiersByUser` read the default identifiers table, so they
  don't apply to this store. `Requests.getUser` and `Requests.getSession` are
  unaffected.
- **SCIM `userName` change.** It adds the new address before it removes the old
  one, so the store refuses it with an `IdentifierRefusedError`, and the SCIM
  route answers `409` with `scimType: "uniqueness"`.
- **Admin `identifiers[]` extras, and the username and phone-number flows.** This
  store holds only email identifiers, so these are refused. Those flows report
  the refusal as an `AuthError`: the store cannot serve them at all.

## Sign-up, user management, API keys, rate limits and tokens

More stores run on the same `DrizzleDatabase` and the same dialect
`tables` (each defaults to `Pg.tables`; pass `Sqlite.tables`, `MySql.tables` or
a `defineTables(...)` result to match your handle). They are not part of
`Drizzle.Layers.layer()`: merge the ones your application uses.

```ts
const stores = Layer.mergeAll(
  Drizzle.Layers.layer(tables), //                          Session, User, Identifier
  Drizzle.EmailPasswordStore.layer(tables), //        EmailPasswordService
  Drizzle.EmailPasswordStore.passwordResetUserLayer(tables), // PasswordResetService
  Drizzle.UserServiceStore.layer(tables), //          UserService, AccountManagement, Admin
  Drizzle.TokenStore.layer(tables), //                EmailVerificationStore + PasswordResetStore
  Drizzle.ApiKeyStore.layer(tables), //               ApiKeyService
  Drizzle.RateLimitStore.layer(tables), //            RateLimiter, IP/RateLimit plugins
  Drizzle.OrganizationStore.layer(tables), //         Auth.Organization.layer
  Drizzle.DeviceAuthorizationStore.layer(tables), //  DeviceAuthorizationService
  Drizzle.AccountActivityStore.layer(tables), //      AccountHygieneService, sign-in recording
).pipe(Layer.provide(Drizzle.Database.databaseLayer(db)));
```

Each namespace also exports the `make` its layer is built from
(`TokenStore.emailVerificationLayer` / `passwordResetLayer` provide one token
store each).

- **`EmailPasswordStore`** works on the users table. `createUser` is a plain
  `INSERT` under a fresh random UUID, so every success is a new user
  (`created: true`); core then claims the address in the identifiers table. The
  user it returns is read back through `UserStore`'s projection. The password
  hash is `users.password_hash`; this is the only store that reads or writes
  it. `passwordResetUserLayer` is the same `setPasswordHash` for
  `PasswordResetService`.
  - On a `defineSchema` mapping it works on your own users table too: map
    `passwordHash` in the users entry (the layer dies with a defect naming it
    when it is missing), and an attribute declared under `promoted` is written
    to its own column (a sign-up that names none gets the column's database
    default, which the returned user shows). Attributes for a users table with
    no mapped bag fail the sign-up with `AuthError` rather than being dropped.
    It does not write the address onto the row, so a
    [single-table](#single-table-identifiers-opt-in) users table whose
    `email` is NOT NULL still needs the writer shown there.
- **`UserServiceStore`** works on the users table too, and takes a
  `defineSchema` mapping like `EmailPasswordStore` (`passwordHash` need not be
  mapped; it never touches it). `get` reads through `UserStore`'s projection
  (`None` on a miss). `update` is one `UPDATE` that writes the user whole —
  `name` and `image` (`NULL` when absent), `updatedAt` and the attributes — and
  returns the user it was given; an update of a missing user writes nothing.
  Promoted attributes go to their columns (`NULL` when the user no longer has
  one) and the rest replace the bag; attributes a table with no mapped bag
  cannot hold fail with `AuthError`. The services write through
  `updateProfile` (only the named columns) and `updateAttributes` (only the
  named promoted columns, and the bag when a key in it is named, under a
  compare-and-set on `updatedAt` that each bag write moves forward by at least
  a millisecond). If your application writes the bag itself, move
  `updatedAt` too, and keep the column's precision at a millisecond or finer. `delete` removes the user row only:
  core's account deletion (`AdminService.removeUser`, the confirmed
  `AccountManagementService` deletion) deletes the user's credentials,
  sessions and identifiers through their stores first. These are the semantics
  of core's `/sql` `UserServiceStore` (which also drops its own
  `auth_user_roles` rows, a table this package does not have).
- **`ApiKeyStore`** keeps `keyHash`, the SHA-256 digest `ApiKeyService`
  computes (unique index), never the key. Optional fields absent from a key are
  `NULL` and read back absent; instants are timestamps in the table and epoch
  milliseconds in the record. The contract has no atomic "use": `verify` reads
  the key and writes its decremented `remaining` back with `update`.
  `deleteByUserId` deletes every key of one user in one `DELETE`; core calls
  it when it deletes the user, and `verify` refuses a key whose owner
  `UserStore` no longer finds.
- **`RateLimitStore`**'s `increment` never reads, modifies and writes. It runs
  an `UPDATE` that re-opens the key's window when it has expired, then an
  upsert that adds one (inserting a count of `1` for a new key): concurrent
  callers get distinct counts. PostgreSQL and SQLite return the count from the
  upsert (`RETURNING`); MySQL reads it back after `ON DUPLICATE KEY UPDATE`,
  which can only read a later count, never an earlier one. `ttl` is not
  stored, so the table keeps one row per key ever counted: schedule
  `Drizzle.RateLimitStore.purgeExpired(tables)` (a cron trigger, a timer) to
  delete, in one `DELETE`, the rows whose `reset_at` and `blocked_until` have
  both passed. A row inside its window or still blocked stays.
  `purgeExpired(tables, { limit })` caps the rows one call deletes,
  through a derived table that MySQL accepts in `IN`; it returns no count, so
  a cron with a CPU budget runs a fixed number of calls per tick.
- **`TokenStore`** holds email-verification and password-reset tokens in one
  `effect_auth_tokens` table, by `purpose`. `token` is the SHA-256 digest the
  services compute; every read and delete is scoped to the store's purpose, so
  a password-reset request never clears a pending verification. Expiry is the
  services' check: an expired row is returned as found.
- **`DeviceAuthorizationStore`** keeps RFC 8628 requests in
  `effect_auth_device_authorizations`, keyed by the device-code digest with a
  unique index on the user-code digest. The polling interval is
  `poll_interval` (`interval` is reserved on MySQL). With no `RETURNING`,
  `settle` reads the request, then runs one
  `UPDATE … WHERE user_code = ? AND status = 'pending' AND expires_at >= ?`
  and returns the decided request only when the driver reports an affected
  row, so of concurrent decisions exactly one lands; `claimApproval` reads,
  then `DELETE … WHERE device_code = ? AND status = 'approved'`, and hands the
  request to the one caller whose delete hit. Like the token stores, it
  fails with `AuthError` on a driver that reports no affected-row count.
  `defineDeviceAuthorizationTable` maps it onto your own table. Nothing purges
  a request nobody polls again, so expired rows stay until you delete them.
- **`OrganizationStore`** provides the five organization stores: organizations, memberships, invitations,
  teams, team memberships and custom roles in seven `effect_auth_*` tables
  with the same unique indexes as core's `/sql` (one slug per organization,
  one membership per user and organization, one team membership per user and
  team, one definition per role name). Lists are oldest first. MySQL has no
  `RETURNING`, so `updateTeam` updates then re-reads, and `upsertOrgRole`
  updates the `(organization_id, role)` row, inserts when it found none, and
  updates again when a concurrent insert won, keeping the stored id and
  creation time. `deleteOrganization` deletes the team memberships, teams,
  members, invitations, roles and domain claims, then the organization; it
  opens no transaction, so run it inside yours to make it atomic. The store
  omits `listMembersByOrganizationPage`, so SCIM pages in memory.
  Invitations are records, not tokens, so no purge deletes them.
- **`AccountActivityStore`** keeps each user's last sign-in in
  `effect_auth_account_activity`, one row per user who has signed in.
  `SessionService` records every interactive sign-in through it when it is
  provided, `AccountHygieneService` sweeps idle accounts with it, and deleting a
  user deletes the user's row. `recordSignIn` is one upsert whose update keeps
  the later of the stored and the new instant. `listIdle` pages the users
  table by id: a user is idle when their last sign-in, or their creation if they
  never signed in, is before the cut-off. It reads the users table of the
  `tables` it is given, so pass the same tables as the user stores.
- **`OrganizationStore.domainLayer(tables)`** provides
  `OrganizationDomainStore` over `effect_auth_organization_domains`. It is
  not in the list above: add it only when you want domain claims, since
  providing it turns on domain claims and JIT provisioning. On
  PostgreSQL and SQLite a partial unique index holds one verified claim per
  domain; MySQL has no partial indexes, so there only the service's check
  stands.

### Your own API key, token and rate-limit tables

The package's `api_keys` and `tokens` tables keep `user_id` as `text` with no
foreign key. An application whose `users.id` is a `uuid`, or that wants
deleting a user to cascade to its keys and pending tokens in the database,
keeps those tables itself and maps the stores onto them, as `defineSchema` does
for the sign-in stores. `defineApiKeyTable`, `defineTokenTable` and
`defineRateLimitTable` each take one table and the column that holds every
field the store writes; each store's `make` / `layer` (and
`RateLimitStore.purgeExpired`) takes the result in place of `tables`:

```ts
const appApiKeys = pgTable("api_keys", {
  id: text("id").primaryKey(),
  owner: uuid("owner_id")
    .notNull()
    .references(() => appUsers.userId, { onDelete: "cascade" }),
  digest: text("digest").notNull().unique(),
  // ... a column for every other ApiKeyColumnNames field
});

const stores = Layer.mergeAll(
  Drizzle.ApiKeyStore.layer(
    Drizzle.Columns.defineApiKeyTable({
      table: appApiKeys,
      columns: { id: "id", userId: "owner", keyHash: "digest" /* , ... */ },
    }),
  ),
  Drizzle.TokenStore.layer(Drizzle.Columns.defineTokenTable({ table: appTokens, columns: { ... } })),
  Drizzle.RateLimitStore.layer(
    Drizzle.Columns.defineRateLimitTable({ table: appThrottle, columns: { ... } }),
  ),
).pipe(Layer.provide(Drizzle.Database.databaseLayer(db)));
```

The mapping is checked at the type level, as in `defineSchema`: each field
names a column that reads back as the value the store needs (a `uuid` owner
reads back as a `string`). What the table still has to carry: a unique index
on the API key's `keyHash`; `token` as the tokens table's primary key, with one
`purpose` column serving both token stores; and the rate-limit `key` as a
primary key or unique index, since `increment` and `set` upsert on it. Core's
account deletion still deletes a user's keys and tokens through
`deleteByUserId` first, so the cascade is a second guarantee, not the only one.

## Store semantics

The stores implement effect-auth's contracts exactly:

- **`None` on a miss.** `get`, `getByValue` and `setVerified` return
  `Option.none()` rather than failing when there is no matching row, and
  `replace` returns `None` when the identifier it replaces is no longer the
  user's.
- **`getByValue` matches exactly.** Values that differ only by case, accent or
  width are different identifiers on every dialect (on MySQL through the binary
  collation above).
- **Deletes are no-ops** when the row does not exist.
- **Driver failures become `AuthError`** with the original error preserved as
  `cause` — including the unique-index violation raised when two users race for
  the same `(type, value)`. `Auth.Identifier.claimIdentifier` and `Auth.Identifier.replaceIdentifier`
  in core re-read the pair on failure and turn that race into an
  `IdentifierTakenError`.
- **`IdentifierStore.replace` claims, then releases.** The default store inserts
  the new identifier and then deletes the old one. It opens no transaction of its
  own: on a handle inside your transaction the two commit or roll back together;
  otherwise each autocommits, and a failure between them leaves the user holding
  both, never neither. Confirming an email change again releases the old one.
  A value another user holds is refused before anything is deleted.
- **Password hashes live outside `UserStore`.** Only `EmailPasswordStore`
  reads or writes `password_hash`; `UserStore` never selects it.
- **Session ids are token hashes.** The service layer hashes the bearer token
  before it reaches the store; the database never sees a raw token.
- **`SessionStore.createWithinLimit` is atomic**, so `SessionConfig.maxSessionsPerUser`
  works over these stores. It is the one store method that opens a transaction
  (`db.transaction`, a savepoint on a handle that is already a transaction):
  it first writes the user's row back unchanged, which locks it on PostgreSQL
  and MySQL, lists the user's sessions, deletes the ones the cap evicts and
  inserts the new one. SQLite begins it `IMMEDIATE`; on the synchronous SQLite
  drivers (`better-sqlite3`) it runs to completion inside the driver's
  callback. A driver without transactions (D1, `mysql-proxy`) fails the call
  with `AuthError`, so do not configure the cap there. A user kept outside the
  users table takes no lock.

Stores this package does not implement — OAuth accounts, WebAuthn credentials,
one-time tokens (`OneTimeTokenStore`) and the rest — come from the `sql`
package or your own layer.
