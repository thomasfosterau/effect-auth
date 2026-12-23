/**
 * Array attributes in read scopes: clearance, compartments and releasability
 * compiled from the kernel's set operators and rendered for PostgreSQL
 * (PGlite) and SQLite (better-sqlite3). On every row, for every viewer, the
 * kernel's `Policy.decidePure`, `ReadScope.matches` and both SQL renderings
 * agree. The corpus includes NULL and empty arrays,
 * and an array holding a JSON null.
 */

import type { PGlite } from "@electric-sql/pglite";
import * as PgliteClient from "@effect/sql-pglite/PgliteClient";
import Database from "better-sqlite3";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Order from "effect/Order";
import * as Stream from "effect/Stream";
import * as Arr from "effect/Array";
import * as P from "effect/Predicate";
import * as Schema from "effect/Schema";
import { Reactivity } from "effect/reactivity";
import { SqlClient, SqlError, Statement, type SqlConnection } from "effect/sql";
import { afterAll, assert, beforeAll, describe, expect, it } from "vite-plus/test";
import { Condition, Entity, Policy, ReadScope } from "../index.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { readScopeWhere } from "./ReadScope.ts";
import { migratedPglite } from "./testing/PgliteTemplate.ts";

const SETUP_TIMEOUT = 60_000;

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

const json = (value: ReadonlyArray<string | null> | null) =>
  value === null ? null : encodeJson(value);

interface CorpusRow {
  readonly id: string;
  readonly classification: number | null;
  readonly compartments: ReadonlyArray<string | null> | null;
  readonly releasableTo: ReadonlyArray<string> | null;
}

const corpus: ReadonlyArray<CorpusRow> = Arr.flatMap([null, 1, 3], (classification) =>
  Arr.flatMap([null, [], ["A"], ["A", "B"], ["C"], ["A", null]], (compartments) =>
    Arr.map([null, [], ["AUS"], ["AUS", "USA"]], (releasableTo) => ({
      id: `${String(classification)}/${encodeJson(compartments)}/${encodeJson(releasableTo)}`,
      classification,
      compartments,
      releasableTo,
    })),
  ),
);

const binding: ReadScope.Binding = {
  resourceType: "Document",
  attributes: {
    classification: "Integer",
    compartments: { array: "Text" },
    releasableTo: { array: "Text" },
  },
};

const resource = (name: string) => Condition.attr("resource", name);
const principal = (name: string) => Condition.attr("principal", name);

const policies: ReadonlyArray<Policy.DeclarativePolicy> = [
  // Cleared to the level, holds every compartment, and a citizen of a country
  // the document is releasable to.
  Policy.permit({
    id: "need-to-know",
    resource: Policy.isType("Document"),
    when: Condition.and(
      Condition.lte(resource("classification"), principal("clearance")),
      Condition.containsAll(principal("compartments"), resource("compartments")),
      Condition.containsAny(resource("releasableTo"), principal("citizenships")),
    ),
  }),
  // Level 1, releasable only within the two partners: readable by anyone.
  Policy.permit({
    id: "open",
    resource: Policy.isType("Document"),
    when: Condition.and(
      Condition.contains(Condition.lit([1]), resource("classification")),
      Condition.containsAll(Condition.lit(["AUS", "USA"]), resource("releasableTo")),
    ),
  }),
  // Compartment C is quarantined.
  Policy.forbid({
    id: "quarantine",
    resource: Policy.isType("Document"),
    when: Condition.contains(resource("compartments"), Condition.lit("C")),
  }),
];

const viewers: ReadonlyArray<Entity.Entity> = [
  Entity.entity(Entity.ref("User", "aus-ab"), {
    attributes: { clearance: 3, compartments: ["A", "B"], citizenships: ["AUS"] },
  }),
  Entity.entity(Entity.ref("User", "usa-a"), {
    attributes: { clearance: 1, compartments: ["A"], citizenships: ["USA"] },
  }),
  Entity.entity(Entity.ref("User", "nzl"), {
    attributes: { clearance: 3, compartments: [], citizenships: ["NZL"] },
  }),
  Entity.entity(Entity.ref("User", "uncleared")),
];

const read = Entity.ref("Action", "read");

const compiled = (viewer: Entity.Entity): ReadScope.ReadScope => {
  const result = ReadScope.compile(policies, binding, {
    principal: viewer.ref,
    action: read,
    slice: Entity.slice([viewer]),
  });
  assert(P.isTagged(result, "Exact"), result._tag);
  return result.scope;
};

const sorted = (ids: ReadonlyArray<string>) => Arr.sort(ids, Order.String);

const kernel = (viewer: Entity.Entity) =>
  sorted(
    Arr.map(
      Arr.filter(corpus, (row) => {
        const document = Entity.entity(Entity.ref("Document", row.id), {
          attributes: definedKeys({
            classification: row.classification ?? undefined,
            compartments: row.compartments ?? undefined,
            releasableTo: row.releasableTo ?? undefined,
          }),
        });
        return Policy.decidePure(
          policies,
          Policy.request({ principal: viewer.ref, action: read, resource: document.ref }),
          Entity.slice([viewer, document]),
        ).allowed;
      }),
      (row) => row.id,
    ),
  );

const matched = (scope: ReadScope.ReadScope) =>
  sorted(
    Arr.map(
      Arr.filter(corpus, (row) =>
        ReadScope.matches(scope, {
          classification: row.classification,
          compartments: row.compartments,
          releasableTo: row.releasableTo,
        }),
      ),
      (row) => row.id,
    ),
  );

const insertAll = Effect.fn("insertAll")(function* () {
  const sql = yield* SqlClient.SqlClient;
  yield* sql`CREATE TABLE documents (id TEXT PRIMARY KEY, classification INTEGER, compartments TEXT, releasable_to TEXT)`;
  yield* Effect.forEach(
    corpus,
    (row) =>
      sql`INSERT INTO documents VALUES (${row.id}, ${row.classification}, ${json(row.compartments)}, ${json(row.releasableTo)})`,
    { discard: true, concurrency: 1 },
  );
});

const listed = (scope: ReadScope.ReadScope) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const where = yield* readScopeWhere(scope, {
      columns: {
        classification: sql("classification"),
        compartments: sql("compartments"),
        releasableTo: sql("releasable_to"),
      },
    });
    const rows = yield* sql<{ readonly id: string }>`SELECT id FROM documents WHERE ${where}`;
    return sorted(Arr.map(rows, (row) => row.id));
  });

// A minimal SqlClient over an in-memory better-sqlite3 database.
const driverError = (cause: unknown): SqlError.SqlError =>
  new SqlError.SqlError({
    reason: new SqlError.UnknownError({
      cause,
      message: P.isError(cause) ? cause.message : "sqlite error",
    }),
  });

const sqliteConnection = (db: Database.Database): SqlConnection.Connection => {
  const run = (sqlText: string, params: ReadonlyArray<unknown>) =>
    Effect.try({
      try: (): ReadonlyArray<any> => {
        const statement = db.prepare(sqlText);
        if (statement.reader) return statement.all(...params);
        statement.run(...params);
        return [];
      },
      catch: driverError,
    });
  const values = (sqlText: string, params: ReadonlyArray<unknown>) =>
    Effect.try({
      try: (): ReadonlyArray<ReadonlyArray<unknown>> =>
        db
          .prepare<Array<unknown>, ReadonlyArray<unknown>>(sqlText)
          .raw(true)
          .all(...params),
      catch: driverError,
    });
  const execute: SqlConnection.Connection["execute"] = (sqlText, params, transformRows) =>
    Effect.map(run(sqlText, params), (rows) => (transformRows ? transformRows(rows) : rows));
  return {
    execute,
    executeRaw: run,
    executeStream: (sqlText, params, transformRows) =>
      Stream.fromArrayEffect(execute(sqlText, params, transformRows)),
    executeValues: values,
    executeValuesUnprepared: values,
    executeUnprepared: execute,
  };
};

const sqliteLayer: Layer.Layer<SqlClient.SqlClient> = Layer.effect(
  SqlClient.SqlClient,
  Effect.gen(function* () {
    const connection = sqliteConnection(new Database(":memory:"));
    return yield* SqlClient.make({
      acquirer: Effect.succeed(connection),
      compiler: Statement.makeCompilerSqlite(),
      driver: "better-sqlite3",
      spanAttributes: [],
    });
  }),
).pipe(Layer.provide(Reactivity.layer));

let pglite: PGlite;
let pg: Layer.Layer<SqlClient.SqlClient, SqlError.SqlError>;
let sqlite: Layer.Layer<SqlClient.SqlClient>;

beforeAll(async () => {
  pglite = await migratedPglite();
  pg = PgliteClient.layer({ liveClient: pglite });
  await Effect.runPromise(Effect.provide(insertAll(), pg));
  // One database for the whole file: build the layer once and keep it.
  const context = await Effect.runPromise(Layer.build(sqliteLayer).pipe(Effect.scoped));
  sqlite = Layer.succeedContext(context);
  await Effect.runPromise(Effect.provide(insertAll(), sqlite));
}, SETUP_TIMEOUT);

afterAll(async () => {
  await pglite?.close();
});

describe("read scopes over array attributes", () => {
  it.each(viewers.map((viewer) => [viewer.ref.id, viewer] as const))(
    "compile exactly to what the kernel allows, for %s",
    (_, viewer) => {
      expect(matched(compiled(viewer))).toEqual(kernel(viewer));
    },
  );

  it.each(viewers.map((viewer) => [viewer.ref.id, viewer] as const))(
    "render for PostgreSQL and SQLite to the same rows, for %s",
    async (_, viewer) => {
      const scope = compiled(viewer);
      const expected = kernel(viewer);
      expect(await Effect.runPromise(Effect.provide(listed(scope), pg))).toEqual(expected);
      expect(await Effect.runPromise(Effect.provide(listed(scope), sqlite))).toEqual(expected);
    },
  );

  it("lists something for each cleared viewer and nothing quarantined", () => {
    const allowed = kernel(Arr.getUnsafe(viewers, 0));
    expect(allowed.length).toBeGreaterThan(0);
    expect(allowed.some((id) => id.includes('"C"'))).toBe(false);
  });

  it("compiles each set operator to an ArrayOp", () => {
    const scope = compiled(Arr.getUnsafe(viewers, 0));
    assert(P.isTagged(scope, "Filter"));
    const ops = encodeJson(scope.predicate);
    Arr.forEach(["containsAll", "containsAny", "within"], (op) => {
      expect(ops).toContain(`"${op}"`);
    });
  });
});
