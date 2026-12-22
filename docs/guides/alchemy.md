# Storage on Alchemy

The detail of the two Alchemy packages: [`@thomasfosterau/effect-auth-alchemy-cloudflare`](https://github.com/thomasfosterau/effect-auth/blob/trunk/packages/alchemy-cloudflare/README.md) (D1) and [`@thomasfosterau/effect-auth-alchemy-postgres`](https://github.com/thomasfosterau/effect-auth/blob/trunk/packages/alchemy-postgres/README.md). [Auth as an internal Worker on Alchemy](./alchemy-internal-worker.md) is the full deploy recipe.

## Cloudflare D1

### Peers

`alchemy` and `@alchemy.run/cloudflare` (both exactly the release the
effect-auth applications pin), `@thomasfosterau/effect-orm`,
`@thomasfosterau/effect-orm-pg` and `@thomasfosterau/effect-orm-sqlite`
(`^0.6.0 || ^0.7.0`) and `effect` (`^4.2.1`, effect-orm's floor) are required peer
dependencies. Every `@alchemy.run/*` provider peers on `alchemy` at its
own exact version, and beta.85 is the first alchemy on Effect 4.1's
`effect/crypto` modules (beta.84 and earlier import `effect/Crypto`, which 4.1
removed); it peers on `effect ^4.1.0` itself. `@thomasfosterau/effect-auth`
and `@thomasfosterau/effect-auth-orm` come along as dependencies: the stores
are effect-auth-orm's `auth_*` preset (`Preset`).

### Storage layers

Bind the database in your Worker with the provider's
`Cloudflare.D1.QueryDatabase`, and provide `layer(db)` to the handlers that
use effect-auth:

```ts
import * as Cloudflare from "@alchemy.run/cloudflare";
import { Effect } from "effect";
import { HttpServerRequest, HttpServerResponse } from "effect/http";
import * as Auth from "@thomasfosterau/effect-auth";
import * as AuthD1 from "@thomasfosterau/effect-auth-alchemy-cloudflare";

const AuthDatabase = Cloudflare.D1.Database("auth");

// Your auth routes, using effect-auth services over the D1 stores.
const handle = Effect.gen(function* () {
  const request = yield* HttpServerRequest.HttpServerRequest;
  const users = yield* Auth.UserStore.UserStore;
  const user = yield* users.get(new URL(request.url).searchParams.get("id") ?? "");
  return HttpServerResponse.text(user === null ? "unknown" : user.id);
}).pipe(
  // A store failure is an `AuthError`; answer it rather than leak it.
  Effect.catchTag("AuthError", () =>
    Effect.succeed(HttpServerResponse.text("unavailable", { status: 503 })),
  ),
);

export default Cloudflare.Worker(
  "api",
  { main: import.meta.url },
  Effect.gen(function* () {
    // Bind the database at init; build the stores in each event.
    const db = yield* Cloudflare.D1.QueryDatabase(AuthDatabase);
    return {
      fetch: handle.pipe(Effect.provide(AuthD1.Storage.layer(db))),
    };
  }).pipe(Effect.provide(Cloudflare.D1.QueryDatabaseBinding)),
);
```

`AuthD1.Storage.layer(db)` provides every store effect-auth-orm's `auth_*`
preset implements (`Preset.layer`) — `SessionStore`, `UserStore`, `EmailPasswordStore`,
`RateLimitStore`, `EmailVerificationStore`, `ChallengeStore`, `CredentialStore`,
`OAuthStateStore`, `OAuthAccountStore`, `PasswordResetStore`, `MagicLinkStore`,
`EmailOtpStore`, `MultiFactorStore`, `IdentifierStore`, … — all backed by
`auth_`-prefixed tables so they coexist with your application's own schema.
The provider's statements run inside an Alchemy event (they need its
`RuntimeContext`), so the layer is built where the handler runs, and captures
that context for every statement.

For a subset, pick effect-auth-orm's per-store layers over the preset's
tables, on `Preset.clientLayer()` over `D1Client.layer({ db })`:

```ts
import type { QueryDatabaseClient } from "@alchemy.run/cloudflare/D1";
import { Layer } from "effect";
import { Portable, Preset, SessionStore, UserStore } from "@thomasfosterau/effect-auth-orm";
import { D1Client } from "@thomasfosterau/effect-auth-alchemy-cloudflare";

export const SessionStores = (db: QueryDatabaseClient) =>
  Layer.mergeAll(SessionStore.layer(Portable.tables), UserStore.layer(Portable.tables)).pipe(
    Layer.provide(Preset.clientLayer()),
    Layer.provide(D1Client.layer({ db })),
  );
```

`@alchemy.run/cloudflare`'s own `D1/SQL` module is not used: it wraps
`@effect/sql-d1`, whose client dies on a transaction (see below), and several
store methods ask for one.

#### Transactions

D1 has no interactive transactions — `BEGIN` / `COMMIT` / `SAVEPOINT` are
rejected, and `batch()` (statements run in order and rolled back together on
failure) is its only atomic primitive. `D1Client` maps a transaction onto it:
a write that returns no rows is buffered, a statement that returns rows (a
`SELECT`, or a write with `RETURNING`) is sent in one batch with the writes
buffered before it, and `COMMIT` sends the rest as one batch. So:

- The preset's stores keep each record in one row, so nearly every write is
  a single statement (`ON CONFLICT … DO UPDATE`, `UPDATE … RETURNING`) and
  needs no transaction.
- Users, API keys and organizations are read, then written by one compare-and-set
  on the row's `version`, which is atomic by itself; a write that lost is decided
  again. An `outbox` given to the preset gets no such promise: a write can commit
  and its event be lost.
- `SessionStore.createWithinLimit` decides and writes a per-user cap across a
  read, so the D1 layer leaves it out, and `maxSessionsPerUser` is refused at
  build.
- `DualAuthorizationStore` and the organization deletes run in a transaction:
  on D1 their writes commit together between reads, not across one. What was
  sent before a read stays committed if a later batch fails, and D1 isolates
  nothing between batches.

### The `AuthSchema` action

`AuthSchema(id, database)` brings a `Cloudflare.D1.Database` onto the preset's
tables (`auth_users`, `auth_sessions`, `auth_oauth_accounts`, …) on deploy,
with effect-orm's SQLite migrator (`Preset.migrate`). A database an earlier
release's `AuthSchema` created from the core's `/sql` is moved onto them on the
first deploy, its rows kept. It is an Alchemy `Action`, built the way `@alchemy.run/cloudflare`
documents deploy-time database work: its init binds the database with
`Cloudflare.D1.QueryDatabase`, its body runs the migrator through that client, and the application provides
`Cloudflare.D1.QueryDatabaseLocal` — the provider's deploy-time client, over
the Cloudflare HTTP API with the stack's credentials, or the local simulator
under `alchemy dev`:

```ts
import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import { Effect } from "effect";
import { AuthSchema } from "@thomasfosterau/effect-auth-alchemy-cloudflare/AuthSchema";

export default Alchemy.Stack(
  "api",
  { providers: Cloudflare.providers(), state: Cloudflare.state() },
  Effect.gen(function* () {
    const db = yield* Cloudflare.D1.Database("auth");
    yield* AuthSchema("auth-schema", db).pipe(Effect.provide(Cloudflare.D1.QueryDatabaseLocal));
    // … the Worker that binds `db`
  }),
);
```

- **In dependency order** — the engine runs it after the database exists, in
  the same deploy.
- **When its input changes** — the database id and the preset's effect-orm
  snapshot. A replaced database or a library upgrade that changes a table
  re-runs it; an unchanged one is skipped (`alchemy deploy --force` re-runs
  it). The migrator records what it applied in `_effect_orm_schema`, so a
  re-run is harmless, and it refuses a destructive change.
- **No delete** — an Action has none: removing or destroying `AuthSchema` leaves
  the tables. They go with the `Cloudflare.D1.Database` when it is destroyed.
- **One per database** — each call declares its own Action, so a stack can
  apply the schema to several databases under distinct ids. Its type,
  `effect-auth::D1AuthSchema`, differs from the Postgres package's resource.

`Cloudflare.D1.Database`'s own `migrations` is not used for this: it reads one
directory of `.sql` files, which your application's migrations occupy, and the
auth schema is a declaration the migrator diffs, shared with every other
effect-orm deployment.

Outside an Alchemy deploy — a cold start, a script — call `migrate(db)` with a
bound client instead.

> `alchemy` and `@alchemy.run/cloudflare` are **required peer dependencies**.
> The action, the D1 client and their types all come from them; there is no
> vendored or structural copy here.

### API

- `layer(db): Layer<AuthStores, UnsupportedDialectError, RuntimeContext>` — every store of the preset over the client `Cloudflare.D1.QueryDatabase(database)` binds (`AuthStores` is that store set).
- `migrate(db): Effect<void, AuthError, RuntimeContext>` — `Preset.migrate` through that client.
- `purgeExpired(db, options?): Effect<PurgeExpiredResult, AuthError | UnsupportedDialectError, RuntimeContext>` — `Preset.purgeExpired` through that client: deletes every expired row (sessions, OAuth states, WebAuthn challenges, codes, links and tokens, spent rate-limit and lockout rows, decayed OTP failure budgets). Nothing else deletes them, so call it from a cron trigger's `scheduled` handler.
- `AuthSchema(id, database)` — the Alchemy Action (input `AuthSchemaInput`, output `AuthSchemaAttributes`), type `AUTH_SCHEMA_TYPE` (`effect-auth::D1AuthSchema`). It needs a `Cloudflare.D1.QueryDatabase` (`Cloudflare.D1.QueryDatabaseLocal` on deploy).
- `authTableNames` — the tables the schema owns (`Preset.tableNames`).
- `D1Client` — `make({ db })` / `layer({ db })`: a `SqlClient` over a `QueryDatabaseClient`, needing the event's `RuntimeContext`.

### Notes

- **Timestamps** are stored as epoch milliseconds in `BIGINT` columns (SQLite
  treats these as 64-bit `INTEGER`), so dates past 2038 survive the round trip
  on D1.
- **`attributes`** and **`transports`** are JSON `TEXT`; **binary values**
  (WebAuthn challenges and public keys) are base64url `TEXT`.
- Token columns store the SHA-256 hash computed by the service layer — the
  database never sees a raw bearer token.
- effect-auth uses `node:crypto`, so run your Worker with the `nodejs_compat`
  flag.

## Postgres

### Peers

`alchemy` (exactly the release the effect-auth applications pin),
`@effect/sql-pg` (`^4.1.0`), `@thomasfosterau/effect-orm` and
`@thomasfosterau/effect-orm-pg` (`^0.6.0 || ^0.7.0`) and `effect` (`^4.2.1`,
effect-orm's floor) are required peer dependencies.
`@thomasfosterau/effect-auth` and `@thomasfosterau/effect-auth-orm` come along
as dependencies: the stores are effect-auth-orm's `auth_*` preset.

### The Worker side

`@effect/sql-pg` connects with `node:net` / `node:tls`: the Worker needs the
`nodejs_compat` flag.

### The deploy side

On deploy, `AuthSchema` brings the Postgres database onto the preset with
effect-orm's migrator (`Preset.migrate`), first moving the tables an earlier
release's core `/sql` created, their rows kept. A Hyperdrive binding
only exists inside a Worker, so the provider reaches the origin database by
URL:

```ts
import * as Postgres from "@thomasfosterau/effect-auth-alchemy-postgres";

const providers = Postgres.AuthSchema.AuthSchemaProvider({
  database: Postgres.Postgres.database(Redacted.make(process.env.DATABASE_URL)),
});
// in the program:
yield * Postgres.AuthSchema.AuthSchema("auth-schema");
```

Several databases register by name (`AuthSchemaProvider({ databases })`), and
each resource picks one with its `database` prop, as in the D1 package. The
database is held by the provider, never passed in props: props are persisted
state, and a destroy replays them. Tables are dropped only with
`dropOnDelete: true`, and a destroy that cannot resolve its database fails with
`UnknownDatabaseError`. The full recipe, including deploying auth
as an internal-only Worker, is the
[Auth as an internal Worker on Alchemy](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/alchemy-internal-worker.md)
guide.

### API

- `layer(source, options?)`, `migrate(source, options?)`, `purgeExpired(source, options?, purge?)`, `clientLayer(source, options?)` — over a `Hyperdrive` binding (`{ connectionString }`) or a `Redacted` URL (`Source`); `options` (`ClientOptions`) are `@effect/sql-pg`'s pool settings. `AuthStores` is the store set `layer` provides; `layerOver(client)` provides it over any Postgres `SqlClient` layer.
- `database(url, options?)` — the `AuthSchema` target, reached by URL.
- `AuthSchema(id, props?)` — the Alchemy resource (`AuthSchemaProps`: `database?`, `dropOnDelete?`; attributes `AuthSchemaAttributes`), type `AUTH_SCHEMA_TYPE` (`effect-auth::PostgresAuthSchema`).
- `AuthSchemaProvider(options)` — its provider layer, given `{ database }` or `{ databases: { name: db } }` (`AuthSchemaProviderOptions`); `DEFAULT_DATABASE` is the single-database name.
- `PostgresDatabase` / `postgresDatabase(clientLayer)` / `AuthSchemaDatabase` — a target over any Postgres `SqlClient` layer.
- `UnknownDatabaseError` — a resource named a database the provider does not hold.
- `authTableNames` — the tables the schema owns (`Preset.tableNames`). `dropOnDelete` drops them and the migrator's record (`Preset.drop`).

### Notes

- **Timestamps** are stored as epoch milliseconds in `BIGINT` columns, so
  dates past 2038 survive the round trip.
- Token columns store the SHA-256 hash computed by the service layer — the
  database never sees a raw bearer token.
