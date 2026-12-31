/**
 * Renders a core `ReadScope` as a SQL `WHERE` fragment over a relation's
 * columns. Every comparison is guarded by `IS NOT NULL`, so the fragment stays
 * two-valued. An array attribute's column holds a JSON array. It fails closed: a scope attribute with no column renders `1 =
 * 0`, and a set with no fragment is dropped through `withoutSets`.
 *
 * @module read-scope
 */

import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { SqlClient, type Statement } from "effect/sql";
import { ReadScope } from "../index.ts";

/**
 * Where each scope attribute and named set lives in the relation being read.
 *
 * @since 0.1.0
 * @category models
 */
export interface ReadScopeBinding {
  /** Each attribute's column: an identifier (`sql("owner_id")`) or a fragment (`sql.literal("s.owner_id")`). */
  readonly columns: Readonly<Record<string, Statement.Fragment | Statement.Identifier>>;
  /** Each named set as a subquery selecting one column (`sql\`SELECT followee FROM follows WHERE …\``). */
  readonly sets?: Readonly<Record<string, Statement.Fragment>>;
}

/**
 * Render a read scope as a `WHERE` fragment.
 *
 * `AllowAll` renders `1 = 1` and `Deny` renders `1 = 0`, so the result can
 * always be spliced into `WHERE ${fragment}`.
 *
 * @since 0.1.0
 * @category read scope
 */
export const readScopeWhere = (
  scope: ReadScope.ReadScope,
  binding: ReadScopeBinding,
): Effect.Effect<Statement.Fragment, never, SqlClient.SqlClient> =>
  Effect.map(SqlClient.SqlClient, (sql) => {
    const sets = binding.sets ?? {};
    const narrowed = ReadScope.withoutSets(scope, (set) => sets[set] !== undefined);
    const allow = sql.literal("1 = 1");
    const none = sql.literal("1 = 0");

    const column = (name: string): Statement.Fragment | Statement.Identifier =>
      binding.columns[name] ?? none;
    const render = (predicate: ReadScope.Predicate): Statement.Fragment =>
      Match.valueTags(predicate, {
        And: ({ predicates }): Statement.Fragment => sql.and(Array.map(predicates, render)),
        Or: ({ predicates }): Statement.Fragment => sql.or(Array.map(predicates, render)),
        Not: ({ predicate: inner }): Statement.Fragment => sql`NOT (${render(inner)})`,
        IsNull: ({ attribute }): Statement.Fragment => sql`${column(attribute)} IS NULL`,
        Eq: ({ attribute, value }): Statement.Fragment =>
          sql`(${column(attribute)} IS NOT NULL AND ${column(attribute)} = ${bound(sql, value)})`,
        Compare: ({ op, attribute, value }): Statement.Fragment =>
          sql`(${column(attribute)} IS NOT NULL AND ${column(attribute)} ${sql.literal(operators[op])} ${bound(sql, value)})`,
        InSet: ({ attribute, set }): Statement.Fragment =>
          sql`(${column(attribute)} IS NOT NULL AND ${column(attribute)} IN (${sets[set] ?? none}))`,
        ArrayOp: ({ op, attribute, values }): Statement.Fragment =>
          sql`(${column(attribute)} IS NOT NULL AND ${arrayOp(sql, op, column(attribute), values)})`,
      });
    // A predicate reading a column the binding lacks lists nothing.
    const filter = (predicate: ReadScope.Predicate): Statement.Fragment =>
      Array.some(ReadScope.attributes(predicate), (name) => binding.columns[name] === undefined)
        ? none
        : render(predicate);
    return Match.valueTags(narrowed, {
      AllowAll: () => allow,
      Deny: () => none,
      Filter: ({ predicate }) => filter(predicate),
    });
  });

/** SQLite has no boolean, and its drivers refuse to bind one. */
const sqliteValue = (value: ReadScope.Scalar["value"]): string | number =>
  Predicate.isBoolean(value) ? Number(value) : value;

const INT4_MAX = 2_147_483_647;

/**
 * A scalar as the dialect binds it. PostgreSQL types a parameter by the column
 * it is compared with, so a number an `INTEGER` column cannot hold would fail
 * the query; it is cast to a type that can hold it.
 */
const bound = (sql: SqlClient.SqlClient, scalar: ReadScope.Scalar): Statement.Fragment =>
  sql.onDialectOrElse({
    pg: (): Statement.Fragment => {
      if (!Predicate.isTagged(scalar, "Integer") && !Predicate.isTagged(scalar, "Instant")) {
        return sql`${scalar.value}`;
      }
      if (!Number.isSafeInteger(scalar.value)) return sql`CAST(${scalar.value} AS NUMERIC)`;
      return Math.abs(scalar.value) > INT4_MAX
        ? sql`CAST(${scalar.value} AS BIGINT)`
        : sql`${scalar.value}`;
    },
    orElse: (): Statement.Fragment => sql`${sqliteValue(scalar.value)}`,
  });

const operators = { lt: "<", lte: "<=", gt: ">", gte: ">=" } as const;

/**
 * An array attribute's test, over a column holding a JSON array (`TEXT`, or
 * `jsonb` on PostgreSQL). PostgreSQL compares through `jsonb` containment
 * (`@>`), which a GIN index serves; SQLite (D1 included) walks the array with
 * `json_each`, binding a boolean as `1` / `0` as JSON booleans read there.
 */
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

const arrayOp = (
  sql: SqlClient.SqlClient,
  op: ReadScope.ArrayOp["op"],
  column: Statement.Fragment | Statement.Identifier,
  values: ReadonlyArray<ReadScope.Scalar>,
): Statement.Fragment => {
  const raw = Array.map(values, (scalar) => scalar.value);
  return sql.onDialectOrElse({
    pg: (): Statement.Fragment => {
      const jsonb = (items: ReadonlyArray<unknown>): Statement.Fragment =>
        sql`CAST(${encodeJson(items)} AS jsonb)`;
      const held = sql`CAST(${column} AS jsonb)`;
      return Match.value(op).pipe(
        Match.when("containsAll", (): Statement.Fragment => sql`${held} @> ${jsonb(raw)}`),
        Match.when("containsAny", (): Statement.Fragment =>
          Array.isReadonlyArrayNonEmpty(raw)
            ? sql.or(Array.map(raw, (value) => sql`${held} @> ${jsonb([value])}`))
            : sql.literal("1 = 0"),
        ),
        Match.when("within", (): Statement.Fragment => sql`${jsonb(raw)} @> ${held}`),
        Match.exhaustive,
      );
    },
    orElse: (): Statement.Fragment => {
      const items = Array.map(raw, sqliteValue);
      const elements = sql`SELECT 1 FROM json_each(${column})`;
      return Match.value(op).pipe(
        Match.when("containsAll", (): Statement.Fragment =>
          sql.and(Array.map(items, (value) => sql`EXISTS (${elements} WHERE value = ${value})`)),
        ),
        Match.when("containsAny", (): Statement.Fragment =>
          Array.isReadonlyArrayNonEmpty(items)
            ? sql`EXISTS (${elements} WHERE value IN ${sql.in(items)})`
            : sql.literal("1 = 0"),
        ),
        Match.when("within", (): Statement.Fragment =>
          Array.isReadonlyArrayNonEmpty(items)
            ? // `NULL NOT IN (…)` is not true, so a null element is named on its own.
              sql`NOT EXISTS (${elements} WHERE value IS NULL OR value NOT IN ${sql.in(items)})`
            : sql`NOT EXISTS (${elements})`,
        ),
        Match.exhaustive,
      );
    },
  });
};
