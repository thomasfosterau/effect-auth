/**
 * Any `Auth.ReadScope` rendered as a drizzle `WHERE` on PostgreSQL, SQLite or
 * MySQL: what `ReadScope.compile` gives for a policy set, over the columns an
 * application names. Every comparison is guarded by `IS NOT NULL`, so the
 * filter stays two-valued, and it fails closed: an attribute with no column
 * lists nothing and a set with no subquery is dropped through
 * `ReadScope.withoutSets`. An array attribute's column holds a JSON array
 * (`text` or `jsonb` on PostgreSQL, `text` on SQLite, `json` on MySQL).
 *
 * @example
 * ```ts
 * import { sql } from "drizzle-orm"
 * import * as Auth from "@thomasfosterau/effect-auth"
 * import * as Drizzle from "@thomasfosterau/effect-auth-drizzle"
 *
 * const compiled = Auth.ReadScope.compile(policies, {
 *   resourceType: "Document",
 *   attributes: { classification: "Integer", compartments: { array: "Text" } },
 * }, { principal, action: Auth.Entity.ref("Action", "read"), slice })
 * if (compiled._tag === "Exact") {
 *   const where = Drizzle.ReadScopeFilter.readScopeFilter({
 *     dialect: "pg",
 *     columns: { classification: documents.classification, compartments: documents.compartments },
 *   })(compiled.scope)
 *   const rows = await db.select().from(documents).where(where)
 * }
 * ```
 *
 * @since 0.13.0
 * @module read-scope-filter
 */
import {
  and,
  eq,
  gt,
  gte,
  inArray,
  isNotNull,
  isNull,
  lt,
  lte,
  not,
  or,
  sql,
  type SQL,
  type SQLWrapper,
} from "drizzle-orm";
import * as Array from "effect/Array";
import * as Match from "effect/Match";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as Auth from "@thomasfosterau/effect-auth";

/**
 * The SQL dialect a filter renders for: only the array tests differ.
 *
 * @since 0.13.0
 * @category models
 */
export type Dialect = "pg" | "sqlite" | "mysql";

/**
 * Where each scope attribute and named set lives in the relation being read.
 *
 * @since 0.13.0
 * @category models
 */
export interface ReadScopeColumns {
  readonly dialect: Dialect;
  /** Each attribute's column, or any SQL expression. */
  readonly columns: Readonly<Record<string, SQLWrapper>>;
  /** Each named set as a subquery selecting one column. */
  readonly sets?: Readonly<Record<string, SQLWrapper>>;
}

const none: SQL = sql`1 = 0`;

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

const jsonb = (items: ReadonlyArray<unknown>): SQL => sql`CAST(${encodeJson(items)} AS jsonb)`;

const mysqlJson = (items: ReadonlyArray<unknown>): SQL => sql`CAST(${encodeJson(items)} AS JSON)`;

/** SQLite has no boolean: JSON `true` reads as `1` there, and better-sqlite3 binds no boolean. */
const bindable = (dialect: Dialect, value: string | number | boolean): string | number | boolean =>
  dialect === "sqlite" && Predicate.isBoolean(value) ? (value ? 1 : 0) : value;

const INT4_MAX = 2_147_483_647;

/**
 * A scalar to compare a column with. PostgreSQL types a parameter by that
 * column, so a number an `INTEGER` column cannot hold would fail the query; it
 * is cast to a type that can hold it.
 */
const comparable = (
  dialect: Dialect,
  scalar: Auth.ReadScope.Scalar,
): SQL | string | number | boolean => {
  const { value } = scalar;
  if (
    dialect !== "pg" ||
    !(Predicate.isTagged(scalar, "Integer") || Predicate.isTagged(scalar, "Instant"))
  ) {
    return bindable(dialect, value);
  }
  if (!Number.isSafeInteger(value)) return sql`CAST(${value} AS NUMERIC)`;
  return Math.abs(Number(value)) > INT4_MAX ? sql`CAST(${value} AS BIGINT)` : value;
};

const arrayTest = (
  dialect: Dialect,
  op: Auth.ReadScope.ArrayOp["op"],
  column: SQLWrapper,
  values: ReadonlyArray<Auth.ReadScope.Scalar>,
): SQL => {
  const raw = Array.map(values, (scalar) => bindable(dialect, scalar.value));
  return Match.value(dialect).pipe(
    Match.when("pg", (): SQL => {
      const held = sql`CAST(${column} AS jsonb)`;
      return Match.value(op).pipe(
        Match.when("containsAll", (): SQL => sql`${held} @> ${jsonb(raw)}`),
        Match.when("containsAny", (): SQL =>
          Array.isReadonlyArrayNonEmpty(raw)
            ? sql`(${sql.join(
                Array.map(raw, (value) => sql`${held} @> ${jsonb([value])}`),
                sql` OR `,
              )})`
            : none,
        ),
        Match.when("within", (): SQL => sql`${jsonb(raw)} @> ${held}`),
        Match.exhaustive,
      );
    }),
    Match.when("mysql", (): SQL => {
      return Match.value(op).pipe(
        Match.when("containsAll", (): SQL => sql`JSON_CONTAINS(${column}, ${mysqlJson(raw)})`),
        Match.when("containsAny", (): SQL =>
          Array.isReadonlyArrayNonEmpty(raw)
            ? sql`JSON_OVERLAPS(${column}, ${mysqlJson(raw)})`
            : none,
        ),
        Match.when("within", (): SQL => sql`JSON_CONTAINS(${mysqlJson(raw)}, ${column})`),
        Match.exhaustive,
      );
    }),
    Match.when("sqlite", (): SQL => {
      const elements = sql`SELECT 1 FROM json_each(${column})`;
      const list = sql.join(
        Array.map(raw, (value) => sql`${value}`),
        sql`, `,
      );
      return Match.value(op).pipe(
        Match.when("containsAll", (): SQL =>
          Array.isReadonlyArrayNonEmpty(raw)
            ? sql`(${sql.join(
                Array.map(raw, (value) => sql`EXISTS (${elements} WHERE value = ${value})`),
                sql` AND `,
              )})`
            : sql`1 = 1`,
        ),
        Match.when("containsAny", (): SQL =>
          Array.isReadonlyArrayNonEmpty(raw)
            ? sql`EXISTS (${elements} WHERE value IN (${list}))`
            : none,
        ),
        Match.when("within", (): SQL =>
          Array.isReadonlyArrayNonEmpty(raw)
            ? // `NULL NOT IN (…)` is not true, so a null element is named on its own.
              sql`NOT EXISTS (${elements} WHERE value IS NULL OR value NOT IN (${list}))`
            : sql`NOT EXISTS (${elements})`,
        ),
        Match.exhaustive,
      );
    }),
    Match.exhaustive,
  );
};

/**
 * Render a read scope as a `WHERE`. `undefined` means no filter (`AllowAll`),
 * which is what drizzle's `.where(undefined)` reads it as; `Deny` renders
 * `1 = 0`.
 *
 * @since 0.13.0
 * @category rendering
 */
export const readScopeFilter =
  (binding: ReadScopeColumns) =>
  (scope: Auth.ReadScope.ReadScope): SQL | undefined => {
    const sets = binding.sets ?? {};
    const narrowed = Auth.ReadScope.withoutSets(scope, (set) => sets[set] !== undefined);
    const column = (name: string): SQLWrapper => binding.columns[name] ?? none;
    const value = (scalar: Auth.ReadScope.Scalar) => comparable(binding.dialect, scalar);
    const guarded = (name: string, test: SQL): SQL => and(isNotNull(column(name)), test) ?? none;
    const render = (predicate: Auth.ReadScope.Predicate): SQL =>
      Match.valueTags(predicate, {
        And: ({ predicates }): SQL => and(...Array.map(predicates, render)) ?? sql`1 = 1`,
        Or: ({ predicates }): SQL => or(...Array.map(predicates, render)) ?? none,
        Not: ({ predicate: inner }): SQL => not(render(inner)),
        IsNull: ({ attribute }): SQL => isNull(column(attribute)),
        Eq: ({ attribute, value: scalar }): SQL =>
          guarded(attribute, eq(column(attribute), value(scalar))),
        Compare: ({ op, attribute, value: scalar }): SQL =>
          guarded(attribute, comparisons[op](column(attribute), value(scalar))),
        InSet: ({ attribute, set }): SQL =>
          guarded(attribute, inArray(column(attribute), sets[set] ?? none)),
        ArrayOp: ({ op, attribute, values }): SQL =>
          guarded(attribute, arrayTest(binding.dialect, op, column(attribute), values)),
      });
    return Match.valueTags(narrowed, {
      AllowAll: (): SQL | undefined => undefined,
      Deny: (): SQL | undefined => none,
      // A predicate reading a column the binding lacks lists nothing.
      Filter: ({ predicate }): SQL | undefined =>
        Array.some(
          Auth.ReadScope.attributes(predicate),
          (name) => binding.columns[name] === undefined,
        )
          ? none
          : render(predicate),
    });
  };

const comparisons = { lt, lte, gt, gte } as const;
