/**
 * The {@link DrizzleDatabase} seam: the application hands over a drizzle handle
 * of any dialect and driver, Promise- or Effect-shaped. {@link AuthDatabase}
 * describes only the query-builder fragment the stores use. A handle given as
 * an `Effect` is resolved per query, as request-scoped pools on Workers need.
 *
 * @example
 * ```ts
 * import { Layer } from "effect";
 * import { drizzle } from "drizzle-orm/node-postgres";
 * import { Pool } from "pg";
 * import * as Drizzle from "@thomasfosterau/effect-auth-drizzle";
 *
 * const db = drizzle({ client: new Pool({ connectionString: process.env["DATABASE_URL"] }) });
 * const stores = Drizzle.Layers.layer().pipe(Layer.provide(Drizzle.Database.databaseLayer(db)));
 * ```
 *
 * @example
 * ```ts
 * // A handle resolved per query, from the calling request's scope.
 * import { Context, Effect, Layer } from "effect";
 * import * as Drizzle from "@thomasfosterau/effect-auth-drizzle";
 *
 * const RequestDatabase = Context.Reference<PgAsyncDatabase<PgQueryResultHKT>>(
 *   "app/RequestDatabase",
 *   { defaultValue: () => fallbackHandle },
 * );
 *
 * // Built once, for the whole isolate — it holds no connection.
 * const stores = Drizzle.Layers.layer().pipe(Layer.provide(Drizzle.Database.databaseLayer(RequestDatabase)));
 *
 * // Per request, in that request's scope:
 * const handler = program.pipe(Effect.provide(Context.make(RequestDatabase, thisRequestsDb)));
 * ```
 */

import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import type {
  AnyRelations,
  Column,
  InferColumnsDataTypes,
  InferInsertModel,
  InferSelectModel,
  SQL,
  SQLWrapper,
  Table,
} from "drizzle-orm";
import type { MySqlAsyncDatabase, MySqlQueryResultHKT } from "drizzle-orm/mysql-core";
import type { PgAsyncDatabase, PgQueryResultHKT } from "drizzle-orm/pg-core";
import type { SQLiteAsyncDatabase } from "drizzle-orm/sqlite-core";

// ---------------------------------------------------------------------------
// The query-builder fragment the stores use
// ---------------------------------------------------------------------------

/**
 * What running a built drizzle query yields.
 *
 * The classic drivers resolve a `Promise`; drizzle's Effect drivers return an
 * `Effect` whose error channel carries the driver's own query error. The store
 * layer accepts either, so a driver change never reaches the store code.
 */
export type DrizzleResult<A> = Promise<A> | Effect.Effect<A, unknown>;

/** A drizzle query that has been fully built and can be run. */
export interface DrizzleExecutable<out A> {
  execute(): DrizzleResult<A>;
  /**
   * SQLite only: run a query that returns rows. On the synchronous drivers it
   * returns them directly, where `execute()` wraps them in a `Promise`.
   */
  all?(): A;
  /** SQLite only: run a write, synchronously on the synchronous drivers. */
  run?(): DrizzleRunResult;
}

/** What a SQLite driver's `run()` reports: the rows the write changed, among others. */
export interface DrizzleRunResult {
  readonly changes?: number;
}

/** The rows a `SELECT *` over `TTable` yields. */
export type DrizzleRows<TTable extends Table> = Array<InferSelectModel<TTable>>;

/**
 * A `SELECT` yielding `TRow`s, with its `WHERE` already applied: it can still be
 * narrowed by `limit`/`orderBy`, or run as-is.
 */
export interface DrizzleRowSelectFiltered<out TRow> extends DrizzleExecutable<Array<TRow>> {
  limit(limit: number): DrizzleExecutable<Array<TRow>>;
  orderBy(...columns: Array<SQLWrapper>): DrizzleRowSelectOrdered<TRow>;
}

/** A `SELECT` yielding `TRow`s, ordered: it can still be cut by `limit`. */
export interface DrizzleRowSelectOrdered<out TRow> extends DrizzleExecutable<Array<TRow>> {
  limit(limit: number): DrizzleExecutable<Array<TRow>>;
}

/** A `SELECT` yielding `TRow`s, before any `WHERE`. */
export interface DrizzleRowSelectFrom<out TRow> extends DrizzleRowSelectFiltered<TRow> {
  where(where: SQL | undefined): DrizzleRowSelectFiltered<TRow>;
}

/** A `SELECT *` over `TTable` with its `WHERE` already applied. */
export interface DrizzleSelectFiltered<TTable extends Table> extends DrizzleRowSelectFiltered<
  InferSelectModel<TTable>
> {}

/** A `SELECT * ... FROM table`, before any `WHERE`. */
export interface DrizzleSelectFrom<TTable extends Table> extends DrizzleRowSelectFrom<
  InferSelectModel<TTable>
> {}

/** The value `db.select()` returns. */
export interface DrizzleSelectBuilder {
  from<TTable extends Table>(table: TTable): DrizzleSelectFrom<TTable>;
}

/**
 * The columns a projected `SELECT` names, keyed by what the caller wants them
 * called in the result.
 */
export type DrizzleSelectFields = Readonly<Record<string, Column>>;

/**
 * The row a projected `SELECT` over `TFields` yields — drizzle's own
 * `InferColumnsDataTypes`, which reads each column's `data` and nullability
 * straight off the column object.
 */
export type DrizzleSelected<TFields extends DrizzleSelectFields> = InferColumnsDataTypes<TFields>;

/**
 * The value `db.select(fields)` returns.
 *
 * Projecting by column rather than by table is what lets one store serve tables
 * whose column names it does not know: the result is keyed by the store's own
 * field names whatever the columns are called, and typed from the columns
 * themselves. See `Columns.ts`.
 */
export interface DrizzleFieldsSelectBuilder<TFields extends DrizzleSelectFields> {
  from(table: Table): DrizzleRowSelectFrom<DrizzleSelected<TFields>>;
}

/** A value an upsert sets a column to: a plain value, or a SQL expression. */
export type DrizzleUpsertValue = SQLWrapper | string | number | boolean | Date | null;

/** What an upsert sets on the row it found, by column key. */
export type DrizzleUpsertSet = Readonly<Record<string, DrizzleUpsertValue>>;

/** An `INSERT ... ON CONFLICT DO UPDATE` that can still name what it returns. */
export interface DrizzleConflictUpdate extends DrizzleExecutable<unknown> {
  returning<TFields extends DrizzleSelectFields>(
    fields: TFields,
  ): DrizzleExecutable<Array<DrizzleSelected<TFields>>>;
}

/**
 * An `INSERT ... VALUES`, runnable as-is or turned into an upsert.
 *
 * The upsert is the one place the dialects spell differently: PostgreSQL and
 * SQLite have `onConflictDoUpdate` (with `RETURNING`), MySQL has
 * `onDuplicateKeyUpdate` (without). Each handle carries exactly one of the two,
 * so both are optional here and the rate-limit store picks whichever it finds.
 */
export interface DrizzleInsertValues extends DrizzleExecutable<unknown> {
  /** PostgreSQL and SQLite: write nothing when the row's key is taken. */
  onConflictDoNothing?(): DrizzleExecutable<unknown>;
  onConflictDoUpdate?(config: {
    readonly target: Column;
    readonly set: DrizzleUpsertSet;
  }): DrizzleConflictUpdate;
  onDuplicateKeyUpdate?(config: { readonly set: DrizzleUpsertSet }): DrizzleExecutable<unknown>;
}

/** The value `db.insert(table)` returns. */
export interface DrizzleInsertBuilder<TTable extends Table> {
  values(values: InferInsertModel<TTable>): DrizzleInsertValues;
}

/** A statement whose only remaining step is its `WHERE`. */
export interface DrizzleWhereStep {
  where(where: SQL | undefined): DrizzleExecutable<unknown>;
}

/**
 * The value `db.update(table)` returns. A column is set to a value, or to a
 * SQL expression over the row (`remaining - 1`), as every dialect's
 * `set` accepts.
 */
export interface DrizzleUpdateBuilder<TTable extends Table> {
  set(values: {
    readonly [K in keyof InferInsertModel<TTable>]?: InferInsertModel<TTable>[K] | SQL;
  }): DrizzleWhereStep;
}

/**
 * Every drizzle database operation this package performs, in the smallest shape
 * that describes them.
 *
 * A `PgAsyncDatabase`, a `SQLiteAsyncDatabase` (sync or async), a `MySqlAsyncDatabase` and
 * drizzle's Effect databases all implement this fragment at runtime;
 * {@link databaseLayer} and {@link effectDatabaseLayer} are what turn a concrete
 * handle into one.
 */
export interface AuthDatabase {
  select(): DrizzleSelectBuilder;
  select<TFields extends DrizzleSelectFields>(fields: TFields): DrizzleFieldsSelectBuilder<TFields>;
  insert<TTable extends Table>(table: TTable): DrizzleInsertBuilder<TTable>;
  update<TTable extends Table>(table: TTable): DrizzleUpdateBuilder<TTable>;
  delete(table: Table): DrizzleWhereStep;
  /**
   * The driver's own `db.transaction`, which hands `body` a handle on the
   * transaction and returns what `body` returns once committed: a `Promise`
   * on the async Promise drivers, a plain value on the synchronous SQLite
   * drivers and an `Effect` on the Effect drivers (whose error channel also
   * carries the driver's own errors). Only `SessionStore.createWithinLimit`
   * opens one.
   */
  transaction?<R>(body: (tx: AuthDatabase) => R, config?: DrizzleTransactionConfig): R;
  /** SQLite handles only: `"sync"` for the synchronous drivers (`better-sqlite3`, `bun:sqlite`). */
  readonly resultKind?: "sync" | "async";
}

/**
 * What the stores pass `db.transaction`: SQLite's `BEGIN IMMEDIATE`, so a
 * transaction that will write takes the write lock before it reads. The other
 * dialects ignore it.
 */
export interface DrizzleTransactionConfig {
  readonly behavior?: "immediate";
}

// ---------------------------------------------------------------------------
// Effect-shaped handles
// ---------------------------------------------------------------------------

/**
 * A step in a drizzle query chain, named but not otherwise constrained.
 *
 * `never` in the parameter list means "whatever this method takes" — it is the
 * only parameter type every concrete drizzle signature is assignable to, and
 * unlike `any` it lets nothing through on the value side.
 */
type ChainStep<TNext> = (...args: never[]) => TNext;

/**
 * A drizzle handle whose built queries are `Effect`s rather than `Promise`s —
 * `drizzle-orm/effect-postgres`, `effect-pglite`, `effect-mysql2`,
 * `effect-sqlite-*` and the rest of drizzle's Effect drivers.
 *
 * ### Why this is shaped differently from the other doors
 *
 * {@link databaseLayer} names its argument's type exactly (`PgAsyncDatabase`
 * and friends). This door checks the *shape of the builder chain* instead, so
 * one signature covers every Effect driver, whatever dialect and Effect HKT it
 * carries: it checks that `select()` yields a `from()`, that `insert()` yields a `values()`, and so
 * on, down to the `execute()` the store layer calls. The table types cannot be
 * checked at this boundary (no real drizzle handle is assignable to a signature
 * generic over drizzle's shared `Table`, which is why {@link databaseLayer} ends
 * in a cast too), but the rows and inserts the stores see are still derived from
 * the tables they were given.
 */
export interface EffectDrizzleDatabase {
  select: ChainStep<{
    from: ChainStep<{
      where: ChainStep<unknown>;
      limit: ChainStep<unknown>;
      orderBy: ChainStep<unknown>;
      execute: ChainStep<unknown>;
    }>;
  }>;
  insert: ChainStep<{ values: ChainStep<{ execute: ChainStep<unknown> }> }>;
  update: ChainStep<{ set: ChainStep<{ where: ChainStep<unknown> }> }>;
  delete: ChainStep<{ where: ChainStep<{ execute: ChainStep<unknown> }> }>;
}

// ---------------------------------------------------------------------------
// Service
// ---------------------------------------------------------------------------

/**
 * How the stores get hold of a database handle.
 *
 * `database` is run once per query rather than once per layer, so a handle that
 * is itself request-scoped can be resolved from the calling fiber's context.
 * For a fixed handle it is `Effect.succeed(handle)` and costs nothing.
 */
export interface DrizzleHandle {
  readonly database: Effect.Effect<AuthDatabase>;
  /**
   * `"effect"` when the handle's queries, and its transactions, are `Effect`s
   * ({@link effectDatabaseLayer}); omitted for the Promise drivers.
   */
  readonly driver?: "effect";
}

/**
 * Tag for the drizzle database handle the stores read out of context.
 *
 * Provide it with {@link databaseLayer} (Promise-shaped drivers) or
 * {@link effectDatabaseLayer} (Effect-shaped drivers). Both accept either a
 * handle or an `Effect` yielding one.
 */
export class DrizzleDatabase extends Context.Service<DrizzleDatabase, DrizzleHandle>()(
  "@effect-auth/DrizzleDatabase",
) {}

/**
 * Normalise "a handle, or an Effect yielding one" into the per-query Effect the
 * service holds.
 *
 * The erasure is the same one {@link databaseLayer} has always made: each
 * dialect's `select().from()` is *constrained* to its own table brand
 * (`PgTable`, `SQLiteTable`, `MySqlTable`), so no dialect handle is assignable
 * to a signature generic over drizzle's shared `Table` — even though all of them
 * implement it at runtime, which is precisely what the callers' overloads have
 * just checked.
 */
const isHandleEffect = (db: unknown): db is Effect.Effect<unknown> => Effect.isEffect(db);

const toHandle = (db: unknown): DrizzleHandle => ({
  database: isHandleEffect(db)
    ? Effect.map(db, asAuthDatabase)
    : Effect.succeed(asAuthDatabase(db)),
});

const toEffectHandle = (db: unknown): DrizzleHandle => ({ ...toHandle(db), driver: "effect" });

// SAFETY: the callers' overloads have checked `db` is a drizzle PostgreSQL,
// SQLite or MySQL handle, each of which implements `AuthDatabase` at runtime;
// only the dialect table brands keep the types from lining up.
const asAuthDatabase = (db: unknown): AuthDatabase => db as AuthDatabase;

/**
 * Provide a Promise-shaped drizzle handle as {@link DrizzleDatabase}.
 *
 * Accepts any PostgreSQL, SQLite or MySQL handle — `drizzle(...)` from any
 * driver, and the transaction handle passed to `db.transaction(...)`, since
 * each dialect's transaction type extends its database type — either directly
 * or as an `Effect` that yields one.
 *
 * Passing an `Effect` defers the handle to query time: it is run once per query,
 * in the calling fiber, so a handle held in a `Context.Reference` follows the
 * request that set it, as a request-scoped pool on Workers needs.
 *
 * Pair it with the tables for the *same* dialect (`Pg.tables`, `Sqlite.tables`
 * or `MySql.tables`); the store layers take those separately, so the pairing is
 * the caller's to get right.
 */
export function databaseLayer<
  TQueryResult extends PgQueryResultHKT,
  TRelations extends AnyRelations,
>(
  db:
    | PgAsyncDatabase<TQueryResult, TRelations>
    | Effect.Effect<PgAsyncDatabase<TQueryResult, TRelations>>,
): Layer.Layer<DrizzleDatabase>;
/**
 * Provide a Promise-shaped SQLite drizzle handle (or an `Effect` yielding one, run per
 * query) as {@link DrizzleDatabase}. The PostgreSQL overload documents the details.
 */
export function databaseLayer<
  TResultKind extends "sync" | "async",
  TRunResult,
  TRelations extends AnyRelations,
>(
  db:
    | SQLiteAsyncDatabase<TResultKind, TRunResult, TRelations>
    | Effect.Effect<SQLiteAsyncDatabase<TResultKind, TRunResult, TRelations>>,
): Layer.Layer<DrizzleDatabase>;
/**
 * Provide a Promise-shaped MySQL drizzle handle (or an `Effect` yielding one, run per
 * query) as {@link DrizzleDatabase}. The PostgreSQL overload documents the details.
 */
export function databaseLayer<
  TQueryResult extends MySqlQueryResultHKT,
  TRelations extends AnyRelations,
>(
  db:
    | MySqlAsyncDatabase<TQueryResult, TRelations>
    | Effect.Effect<MySqlAsyncDatabase<TQueryResult, TRelations>>,
): Layer.Layer<DrizzleDatabase>;
export function databaseLayer(db: unknown): Layer.Layer<DrizzleDatabase> {
  return Layer.succeed(DrizzleDatabase, toHandle(db));
}

/**
 * Provide an Effect-shaped drizzle handle as {@link DrizzleDatabase}.
 *
 * This is the door for `drizzle-orm/effect-postgres` and its siblings, whose
 * queries *are* `Effect`s: the stores run them directly, so nothing in the path
 * from `Auth.SessionStore` to the database crosses a Promise boundary. See
 * {@link EffectDrizzleDatabase} for what this door can and cannot check.
 *
 * As with {@link databaseLayer}, passing an `Effect` instead of a handle defers
 * the handle to query time. With an Effect-shaped driver that is the whole
 * request-scoped-pool story: the handle lives in the request's Effect context
 * and needs no `AsyncLocalStorage` to find its way to the query.
 *
 * @example
 * ```ts
 * import * as PgDrizzle from "drizzle-orm/effect-postgres";
 *
 * const stores = Drizzle.Layers.layer(Drizzle.Pg.tables).pipe(
 *   Layer.provide(Drizzle.Database.effectDatabaseLayer(PgDrizzle.makeWithDefaults())),
 * );
 * ```
 */
export function effectDatabaseLayer(
  db: EffectDrizzleDatabase | Effect.Effect<EffectDrizzleDatabase>,
): Layer.Layer<DrizzleDatabase> {
  return Layer.succeed(DrizzleDatabase, toEffectHandle(db));
}
