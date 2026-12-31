/**
 * Plumbing every store and schema module shares, so the `AuthError` contract
 * and the table-name defaults cannot drift. Not re-exported.
 *
 * @internal
 */

import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as DateTime from "effect/DateTime";
import * as Exit from "effect/Exit";
import * as HashMap from "effect/HashMap";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as SchemaGetter from "effect/SchemaGetter";
import * as Auth from "@thomasfosterau/effect-auth";
import type { SQL, Table } from "drizzle-orm";
import type {
  AuthDatabase,
  DrizzleExecutable,
  DrizzleHandle,
  DrizzleTransactionConfig,
  DrizzleResult,
  DrizzleSelected,
  DrizzleSelectFields,
} from "./Database.ts";
import { defaultTableNames, type TableNames } from "./Schema.ts";

/** `A` with every key that may hold `null` or `undefined` made optional and non-nullable. */
export type PresentKeys<A> = {
  [K in keyof A as null extends A[K] ? never : undefined extends A[K] ? never : K]: A[K];
} & {
  [K in keyof A as null extends A[K] ? K : undefined extends A[K] ? K : never]?: NonNullable<A[K]>;
} extends infer B
  ? { [K in keyof B]: B[K] }
  : never;

/**
 * Drops the keys of `fields` whose value is `null` or `undefined`: a nullable
 * column maps to an optional record field, which `exactOptionalPropertyTypes`
 * spells by leaving the key out.
 *
 * @internal
 */
export function presentKeys<const A extends object>(fields: A): PresentKeys<A>;
export function presentKeys(fields: Record.ReadonlyRecord<string, unknown>): object {
  return Record.filter(fields, Predicate.isNotNullish);
}

/**
 * Run a drizzle query, mapping any driver rejection to the `AuthError` the
 * store interfaces expose while preserving the underlying cause.
 *
 * `label` names the operation (`"session.get"`, `"identifier.create"`, ...) and
 * shows up verbatim in the error message, so a failure points at the call site
 * without a stack trace.
 *
 * A built query is a `Promise` on the classic drivers and an `Effect` on
 * drizzle's Effect drivers; both are handled here so the store code is written
 * once. The Effect branch runs the driver's own Effect directly — no
 * `Promise` round trip, no fiber hand-off.
 *
 * @internal
 */
export const run = <A>(
  label: string,
  query: () => DrizzleResult<A> | A,
): Effect.Effect<A, Auth.Errors.AuthError> => {
  const toAuthError = (cause: unknown): Auth.Errors.AuthError =>
    new Auth.Errors.AuthError({ message: `drizzle ${label} failed`, cause });

  // A synchronous SQLite driver's `all()` / `run()` hand back the result
  // itself, which stays synchronous so a transaction body can run inside that
  // driver's callback.
  const execute = (result: DrizzleResult<A> | A): Effect.Effect<A, Auth.Errors.AuthError> =>
    Effect.isEffect(result)
      ? Effect.mapError(result, toAuthError)
      : Predicate.isPromiseLike(result)
        ? Effect.tryPromise({ try: () => result, catch: toAuthError })
        : Effect.succeed(result);

  // Building the query can itself throw (a malformed `WHERE`, a column the
  // handle does not know); that is the same class of failure as a rejection
  // and surfaces the same way.
  return Effect.flatten(Effect.try({ try: () => execute(query()), catch: toAuthError }));
};

/**
 * Bind a {@link DrizzleHandle} into the `run`-shaped helper the stores use.
 *
 * The handle is resolved *per query* rather than captured once, which is what
 * lets an application hand over a request-scoped connection: `build` runs in the
 * calling fiber, so a handle held in a `Context.Reference` is the one that
 * fiber's request set.
 *
 * @internal
 */
export const queryRunner =
  (handle: DrizzleHandle) =>
  <A>(
    label: string,
    build: (db: AuthDatabase) => DrizzleResult<A>,
  ): Effect.Effect<A, Auth.Errors.AuthError> =>
    Effect.flatMap(handle.database, (db) => run(label, () => build(db)));

/** The per-query runner {@link queryRunner} produces. @internal */
export type Query = ReturnType<typeof queryRunner>;

/** A failed transaction body, thrown through the driver so that it rolls back. */
class RolledBack extends Schema.TaggedError<RolledBack, { readonly brand: unique symbol }>()(
  "RolledBack",
  {
    exit: Schema.Any,
  },
) {}

const transactionFailure =
  (label: string) =>
  (cause: unknown): Auth.Errors.AuthError => {
    const failure = cause instanceof RolledBack ? Cause.squash(cause.exit.cause) : cause;
    return failure instanceof Auth.Errors.AuthError
      ? failure
      : new Auth.Errors.AuthError({ message: `drizzle ${label} failed`, cause: failure });
  };

/** `exit`'s value, or a throw that makes the driver roll the transaction back. */
const settle = <A>(exit: Exit.Exit<A, Auth.Errors.AuthError>): A => {
  if (Exit.isSuccess(exit)) return exit.value;
  throw new RolledBack({ exit });
};

/**
 * How a transaction body runs its queries: `rows` for a query that returns
 * rows, `write` for one that does not. The split is the synchronous SQLite
 * drivers', whose transaction callback must not await: there a query runs
 * through `all()` or `run()`, which return synchronously.
 *
 * @internal
 */
export interface TransactionQuery {
  readonly rows: <A>(
    label: string,
    build: (db: AuthDatabase) => DrizzleExecutable<A>,
  ) => Effect.Effect<A, Auth.Errors.AuthError>;
  readonly write: (
    label: string,
    build: (db: AuthDatabase) => DrizzleExecutable<unknown>,
  ) => Effect.Effect<unknown, Auth.Errors.AuthError>;
}

const asyncQueries = (tx: AuthDatabase): TransactionQuery => ({
  rows: (label, build) => run(label, () => build(tx).execute()),
  write: (label, build) => run(label, () => build(tx).execute()),
});

const syncQueries = (tx: AuthDatabase): TransactionQuery => ({
  rows: (label, build) =>
    run(label, () => {
      const query = build(tx);
      return query.all === undefined ? query.execute() : query.all();
    }),
  write: (label, build) =>
    run(label, () => {
      const query = build(tx);
      return query.run === undefined ? query.execute() : query.run();
    }),
});

/**
 * Run `body` in one transaction of the handle's driver, its queries on the
 * transaction's own handle. The Effect drivers run it as an `Effect`; the
 * synchronous SQLite drivers run it to completion inside the driver's
 * callback, through `all()` and `run()`; the other drivers run it as a
 * `Promise`. A failure of `body` rolls the transaction back and surfaces
 * unchanged. SQLite begins `IMMEDIATE`. On a handle that is already a
 * transaction, the driver opens a savepoint.
 *
 * @internal
 */
export const transaction = <A>(
  handle: DrizzleHandle,
  label: string,
  body: (query: TransactionQuery) => Effect.Effect<A, Auth.Errors.AuthError>,
): Effect.Effect<A, Auth.Errors.AuthError> =>
  Effect.flatMap(handle.database, (db) => {
    const begin = db.transaction?.bind(db);
    if (begin === undefined) {
      return Effect.fail(
        new Auth.Errors.AuthError({ message: `drizzle ${label}: the handle has no transaction` }),
      );
    }
    const failed = transactionFailure(label);
    const config: DrizzleTransactionConfig | undefined =
      db.resultKind === undefined ? undefined : { behavior: "immediate" };
    if (handle.driver === "effect") {
      // The driver's Effect also fails with its own `SqlError`s, which
      // `failed` wraps like any other.
      return Effect.flatMap(
        Effect.try({ try: () => begin((tx) => body(asyncQueries(tx)), config), catch: failed }),
        (result) => Effect.mapError(result, failed),
      );
    }
    if (db.resultKind === "sync") {
      return Effect.try({
        try: () => begin((tx) => settle(Effect.runSyncExit(body(syncQueries(tx)))), config),
        catch: failed,
      });
    }
    return Effect.tryPromise({
      try: (signal) =>
        begin(
          async (tx) => settle(await Effect.runPromiseExit(body(asyncQueries(tx)), { signal })),
          config,
        ),
      catch: failed,
    });
  });

/**
 * The first row of `table` matching `where`, projected onto `fields`, or
 * `None` on a miss.
 *
 * @internal
 */
export const selectOne = <TFields extends DrizzleSelectFields>(
  query: Query,
  label: string,
  fields: TFields,
  table: Table,
  where: SQL,
): Effect.Effect<Option.Option<DrizzleSelected<TFields>>, Auth.Errors.AuthError> =>
  query(label, (db) => db.select(fields).from(table).where(where).limit(1).execute()).pipe(
    Effect.map(Array.head),
  );

/**
 * One entry of a batch of by-id lookups: the request carries the id, and the
 * entry is completed with the found value or `None`.
 *
 * @internal
 */
export interface ByIdEntry<A> {
  readonly request: { readonly id: string };
  completeUnsafe(exit: Exit.Exit<Option.Option<A>>): void;
}

/**
 * Answer a batch of by-id lookups with one query: dedupe the requested ids,
 * fetch their rows with `fetchRows`, and complete each entry with its row's
 * value, or `None` on a miss.
 *
 * @internal
 */
export const completeById = <Row extends { readonly id: string }, A, E>(
  entries: ReadonlyArray<ByIdEntry<A>>,
  fetchRows: (ids: Array<string>) => Effect.Effect<ReadonlyArray<Row>, E>,
  toValue: (row: Row) => A,
): Effect.Effect<void, E> =>
  Effect.map(fetchRows(Array.dedupe(entries.map((entry) => entry.request.id))), (rows) => {
    const byId = HashMap.fromIterable(rows.map((row) => [row.id, toValue(row)] as const));
    Array.forEach(entries, (entry) =>
      entry.completeUnsafe(Exit.succeed(HashMap.get(byId, entry.request.id))),
    );
  });

/**
 * Fill in the `effect_auth_*` defaults for any table name the caller omitted.
 *
 * @internal
 */
export const resolveTableNames = (names?: Partial<TableNames>): TableNames => ({
  ...defaultTableNames,
  ...names,
});

/** One driver's report of the rows a statement touched. */
const AffectedRowsHeader = Schema.Union([
  Schema.Struct({ affectedRows: Schema.Finite }),
  Schema.Struct({ rowCount: Schema.Finite }),
  Schema.Struct({ changes: Schema.Finite }),
  Schema.Struct({ rowsAffected: Schema.Finite }),
  Schema.Struct({ meta: Schema.Struct({ changes: Schema.Finite }) }),
]);

/**
 * The number of rows a `DELETE` / `UPDATE` touched, decoded from whatever the
 * driver's `execute()` resolved to. The shapes differ by driver: PGlite and
 * mysql2 carry `affectedRows` (mysql2 in a `[ResultSetHeader, …]` pair),
 * node-postgres `rowCount`, better-sqlite3 `changes`, libsql `rowsAffected`
 * and D1 `meta.changes`.
 */
const AffectedRows = Schema.Union([
  AffectedRowsHeader,
  Schema.TupleWithRest(Schema.Tuple([AffectedRowsHeader]), [Schema.Unknown]),
]).pipe(
  Schema.decodeTo(Schema.Finite, {
    decode: SchemaGetter.transform((result) => {
      const header = globalThis.Array.isArray(result) ? result[0] : result;
      return "affectedRows" in header
        ? header.affectedRows
        : "rowCount" in header
          ? header.rowCount
          : "changes" in header
            ? header.changes
            : "rowsAffected" in header
              ? header.rowsAffected
              : header.meta.changes;
    }),
    encode: SchemaGetter.forbidden(() => "affected-row counts are read, never written"),
  }),
);

/**
 * Run a write and count the rows it touched, from its driver result, for a
 * compare-and-set that cannot use `RETURNING` (MySQL has none). A driver
 * that reports no count fails as `AuthError` rather than let the caller
 * guess.
 *
 * @internal
 */
export const affectedRows = <E>(
  label: string,
  write: Effect.Effect<unknown, E>,
): Effect.Effect<number, E | Auth.Errors.AuthError> =>
  Effect.flatMap(write, (result) =>
    Effect.fromOption(Schema.decodeUnknownOption(AffectedRows)(result)).pipe(
      Effect.mapError(
        () =>
          new Auth.Errors.AuthError({
            message: `drizzle ${label}: the driver reported no affected-row count`,
          }),
      ),
    ),
  );

/** An instant as the `Date` a `mode: "date"` / `timestamp_ms` column takes. */
export const toColumn: (value: DateTime.Utc) => Date = DateTime.toDateUtc;

/** A column's `Date` back to an instant. */
export const fromColumn: (date: Date) => DateTime.Utc = DateTime.fromDateUnsafe;
