/**
 * Plumbing every store shares, so the `AuthError` contract cannot drift. Not
 * re-exported.
 *
 * @internal
 */

import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as HashMap from "effect/HashMap";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Result from "effect/Result";
import * as Auth from "@thomasfosterau/effect-auth";
import type * as OrmTable from "@thomasfosterau/effect-orm/Table";
import type { AnyClient, OrmHandle } from "./Database.ts";

type PresentValue<V> = V extends Option.Option<infer A> ? A : V;
type HasOption<V> = true extends (V extends Option.Option<unknown> ? true : false) ? true : false;

/** `A` with every `Option` or possibly-undefined key made optional and unwrapped. */
export type PresentKeys<A> = {
  [K in keyof A as undefined extends A[K] ? never : HasOption<A[K]> extends true ? never : K]: A[K];
} & {
  [
    K in keyof A as undefined extends A[K] ? K : HasOption<A[K]> extends true ? K : never
  ]?: PresentValue<Exclude<A[K], undefined>>;
} extends infer B
  ? { [K in keyof B]: B[K] }
  : never;

/**
 * Unwraps `Option.some` and drops `Option.none` and `undefined`: a nullable
 * column maps to an optional record field, which `exactOptionalPropertyTypes`
 * spells by leaving the key out.
 */
export function presentKeys<const A extends object>(fields: A): PresentKeys<A>;
export function presentKeys(fields: Record.ReadonlyRecord<string, unknown>): object {
  return Record.filterMap(fields, (value) =>
    Option.match(valueOption(value), {
      onNone: () => Result.failVoid,
      onSome: Result.succeed,
    }),
  );
}

/** A bare or `Option` column value as an `Option`. */
export const valueOption = <A>(value: A | Option.Option<A> | undefined): Option.Option<A> =>
  Option.isOption(value) ? value : Option.fromUndefinedOr(value);

/** A bare or `Option` column value, with a fallback for an absent one. */
export const valueOrElse = <A>(value: A | Option.Option<A> | undefined, onNone: () => A): A =>
  Option.getOrElse(valueOption(value), onNone);

/** A defined value stays bare for `NOT NULL` columns; a nullish one writes SQL `NULL`. */
export const writeOptional = <A>(
  value: A | null | undefined,
): NonNullable<A> | Option.Option<never> =>
  value === null || value === undefined ? Option.none() : value;

/** `effect`, with any failure as the `AuthError` the store interfaces expose. */
const run = <A, E>(
  label: string,
  effect: Effect.Effect<A, E>,
): Effect.Effect<A, Auth.Errors.AuthError> =>
  Effect.mapError(effect, (cause) =>
    cause instanceof Auth.Errors.AuthError
      ? cause
      : new Auth.Errors.AuthError({ message: `effect-orm ${label} failed`, cause }),
  );

/** A select builder's `.primary()`, which every select has. */
interface Routable<Q> {
  primary(): Q;
}

/** Runs one query against the handle's client, resolved for this query. */
export interface Query {
  <A, E>(
    label: string,
    build: (db: AnyClient) => Effect.Effect<A, E>,
  ): Effect.Effect<A, Auth.Errors.AuthError>;
}

/** Bind a handle into the per-query runner the stores use. */
export const queryRunner =
  (handle: OrmHandle): Query =>
  (label, build) =>
    Effect.flatMap(handle.client, (db) =>
      run(
        label,
        Effect.suspend(() => build(db)),
      ),
    );

/**
 * A plain read: on the primary unless the handle allows replica reads. A read
 * that follows a store's own write takes `.primary()` itself.
 */
export const routed =
  (handle: OrmHandle) =>
  <Q extends Routable<Q>>(query: Q): Q =>
    handle.replicaReads ? query : query.primary();

/**
 * Run `body` in one transaction on the handle's client. Nested in another
 * transaction, it becomes a savepoint. A failure of `body` rolls it back and
 * surfaces unchanged.
 */
export const transaction = <A>(
  handle: OrmHandle,
  label: string,
  body: (query: Query) => Effect.Effect<A, Auth.Errors.AuthError>,
): Effect.Effect<A, Auth.Errors.AuthError> =>
  Effect.flatMap(handle.client, (db) =>
    run(
      label,
      db.transaction(
        body((step, build) =>
          run(
            step,
            Effect.suspend(() => build(db)),
          ),
        ),
      ),
    ),
  );

/** One entry of a batch of by-id lookups. */
export interface ByIdEntry<A> {
  readonly request: { readonly id: string };
  completeUnsafe(exit: Exit.Exit<Option.Option<A>>): void;
}

/**
 * Answer a batch of by-id lookups with one query: dedupe the ids, fetch their
 * rows, and complete each entry with its row's value or `None`.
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

/** Whether a compare-and-set's `RETURNING` came back with a row. */
export const landed = (rows: ReadonlyArray<unknown>): boolean =>
  Array.isReadonlyArrayNonEmpty(rows);

/**
 * Rows of a select over a mapping's columns, as the row type the store reads.
 * The columns' codecs decoded each value, and the mapping's `ColumnKey`s
 * checked that each column reads back as its field's type.
 */
/** A select over a mapping's columns, keyed by result field. */
export interface ColumnSelection {
  readonly [field: string]: OrmTable.AnyColumn;
}

export const rowsAs =
  <Row>() =>
  (rows: ReadonlyArray<unknown>): ReadonlyArray<Row> =>
    // SAFETY: see above; the select's own type is lost through `AnyColumn`.
    rows as ReadonlyArray<Row>;
