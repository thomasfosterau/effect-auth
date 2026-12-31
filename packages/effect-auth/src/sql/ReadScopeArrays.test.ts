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
import * as Arbitrary from "effect/Arbitrary";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Order from "effect/Order";
import * as Stream from "effect/Stream";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { Reactivity } from "effect/reactivity";
import { SqlClient, SqlError, Statement, type SqlConnection } from "effect/sql";
import { it } from "@effect/vitest";
import { afterAll, assert, beforeAll, describe, expect } from "vite-plus/test";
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

const corpus: ReadonlyArray<CorpusRow> = Array.flatMap([null, 1, 3], (classification) =>
  Array.flatMap([null, [], ["A"], ["A", "B"], ["C"], ["A", null]], (compartments) =>
    Array.map([null, [], ["AUS"], ["AUS", "USA"]], (releasableTo) => ({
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
  assert(Predicate.isTagged(result, "Exact"), result._tag);
  return result.scope;
};

const sorted = (ids: ReadonlyArray<string>) => Array.sort(ids, Order.String);

const kernel = (viewer: Entity.Entity) =>
  sorted(
    Array.map(
      Array.filter(corpus, (row) => {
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
    Array.map(
      Array.filter(corpus, (row) =>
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

    return sorted(Array.map(rows, (row) => row.id));
  });

// A minimal SqlClient over an in-memory better-sqlite3 database.
const driverError = (cause: unknown): SqlError.SqlError =>
  new SqlError.SqlError({
    reason: new SqlError.UnknownError({
      cause,
      message: Predicate.isError(cause) ? cause.message : "sqlite error",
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
  await Effect.runPromise(Effect.provide(insertItems("BOOLEAN"), pg));
  await Effect.runPromise(Effect.provide(insertItems("INTEGER"), sqlite));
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
    const allowed = kernel(Array.getUnsafe(viewers, 0));
    expect(allowed.length).toBeGreaterThan(0);
    expect(allowed.some((id) => id.includes('"C"'))).toBe(false);
  });

  it("compiles each set operator to an ArrayOp", () => {
    const scope = compiled(Array.getUnsafe(viewers, 0));
    assert(Predicate.isTagged(scope, "Filter"));
    const ops = encodeJson(scope.predicate);
    Array.forEach(["containsAll", "containsAny", "within"], (op) => {
      expect(ops).toContain(`"${op}"`);
    });
  });
});

// ---------------------------------------------------------------------------
// Generated conditions over every attribute kind
// ---------------------------------------------------------------------------

interface Item {
  readonly id: string;
  readonly owner: string | null;
  readonly name: string | null;
  readonly count: number | null;
  readonly ratio: number | null;
  readonly draft: boolean | null;
  readonly tags: ReadonlyArray<string | null> | null;
  readonly levels: ReadonlyArray<number> | null;
  readonly flags: ReadonlyArray<boolean> | null;
}

const NAMES = [null, "a", "A", "", "1", "a'b", "é", "e\u0301", "true", "%"] as const;
const COUNTS = [null, 0, 1, -1, 2_147_483_647] as const;
const RATIOS = [null, 0.1, 1, -0.5] as const;
const TAGS = [null, [], ["a"], ["1", "a"], ["A", null], ['"', "é"]] as const;
const LEVELS = [null, [], [1], [0, 2]] as const;
const FLAGS = [null, [], [true], [false, true]] as const;
const at = <A>(values: ReadonlyArray<A>, index: number): A =>
  Array.getUnsafe(values, index % values.length);

/** The lists' lengths are not multiples of each other, so their values meet in many ways. */
const items: ReadonlyArray<Item> = Array.makeBy(120, (index) => ({
  id: `item-${index}`,
  owner: at([null, "ada", "bob"], index),
  name: at(NAMES, index),
  count: at(COUNTS, Math.floor(index / 2)),
  ratio: at(RATIOS, Math.floor(index / 3)),
  draft: at([null, true, false], Math.floor(index / 5)),
  tags: at(TAGS, Math.floor(index / 7)),
  levels: at(LEVELS, Math.floor(index / 11)),
  flags: at(FLAGS, Math.floor(index / 13)),
}));

const itemBinding: ReadScope.Binding = {
  resourceType: "Item",
  attributes: {
    owner: { entity: "User" },
    name: "Text",
    count: "Integer",
    ratio: "Double",
    draft: "Boolean",
    tags: { array: "Text" },
    levels: { array: "Integer" },
    flags: { array: "Boolean" },
  },
};

/** SQLite has no boolean, so its column holds `1` / `0`. */
const insertItems = Effect.fn("insertItems")(function* (booleans: "BOOLEAN" | "INTEGER") {
  const sql = yield* SqlClient.SqlClient;
  yield* sql`CREATE TABLE items (id TEXT PRIMARY KEY, owner TEXT, name TEXT, count INTEGER, ratio DOUBLE PRECISION, draft ${sql.literal(booleans)}, tags TEXT, levels TEXT, flags TEXT)`;
  const draft = (value: boolean | null) =>
    value === null || booleans === "BOOLEAN" ? value : Number(value);
  yield* Effect.forEach(
    items,
    (row) =>
      sql`INSERT INTO items VALUES (${row.id}, ${row.owner}, ${row.name}, ${row.count}, ${row.ratio}, ${draft(row.draft)}, ${jsonOrNull(row.tags)}, ${jsonOrNull(row.levels)}, ${jsonOrNull(row.flags)})`,
    { discard: true, concurrency: 1 },
  );
});

const jsonOrNull = (value: ReadonlyArray<unknown> | null) =>
  value === null ? null : encodeJson(value);

const LITERALS: ReadonlyArray<Entity.AttributeValue> = [
  "a",
  "A",
  "",
  "1",
  "a'b",
  "é",
  "%",
  "ada",
  "true",
  0,
  1,
  -1,
  2,
  0.1,
  0.5,
  3_000_000_000,
  1e300,
  true,
  false,
  Entity.entityValue(Entity.ref("User", "ada")),
  Entity.entityValue(Entity.ref("Group", "ada")),
];

const ATTRIBUTES = ["owner", "name", "count", "ratio", "draft", "tags", "levels", "flags"] as const;

const oneOf = <A>(...choices: ReadonlyArray<Arbitrary.Arbitrary<A>>): Arbitrary.Arbitrary<A> =>
  Arbitrary.flatMap(
    Arbitrary.schema(Schema.Literals(Array.map(choices, (_, index) => index))),
    (index) => Array.getUnsafe(choices, index),
  );

const literal = Arbitrary.map(
  Arbitrary.schema(Schema.Literals(Array.map(LITERALS, (_, index) => index))),
  (index) => Array.getUnsafe(LITERALS, index),
);
const rowAttribute = Arbitrary.map(Arbitrary.schema(Schema.Literals(ATTRIBUTES)), resource);
// Equality with a whole array is reported inexact, never compiled.
const scalarAttribute = Arbitrary.map(
  Arbitrary.schema(Schema.Literals(["owner", "name", "count", "ratio", "draft"])),
  resource,
);
const known = Arbitrary.map(literal, Condition.lit);
const knownSet = Arbitrary.map(Arbitrary.array(literal, { maxLength: 3 }), Condition.lit);

const leaf: Arbitrary.Arbitrary<Condition.Condition> = oneOf<Condition.Condition>(
  Arbitrary.map(Arbitrary.all([scalarAttribute, known]), ([row, value]) =>
    Condition.eq(row, value),
  ),
  Arbitrary.map(
    Arbitrary.all([
      Arbitrary.schema(Schema.Literals(["lt", "lte", "gt", "gte"])),
      rowAttribute,
      known,
    ]),
    ([op, left, right]) => ({ _tag: "Compare", op, left, right }),
  ),
  Arbitrary.map(Arbitrary.all([rowAttribute, known]), ([row, value]) =>
    Condition.contains(row, value),
  ),
  Arbitrary.map(Arbitrary.all([knownSet, scalarAttribute]), ([set, row]) =>
    Condition.contains(set, row),
  ),
  Arbitrary.map(Arbitrary.all([rowAttribute, knownSet]), ([row, set]) =>
    Condition.containsAll(row, set),
  ),
  Arbitrary.map(Arbitrary.all([knownSet, rowAttribute]), ([set, row]) =>
    Condition.containsAll(set, row),
  ),
  Arbitrary.map(Arbitrary.all([rowAttribute, knownSet]), ([row, set]) =>
    Condition.containsAny(row, set),
  ),
  Arbitrary.map(Arbitrary.schema(Schema.Literals(ATTRIBUTES)), (name) =>
    Condition.has("resource", name),
  ),
);

const conditions = (depth: number): Arbitrary.Arbitrary<Condition.Condition> => {
  if (depth === 0) return leaf;
  const inner = conditions(depth - 1);
  const several = Arbitrary.array(inner, { maxLength: 3 });
  return oneOf<Condition.Condition>(
    leaf,
    Arbitrary.map(inner, Condition.not),
    Arbitrary.map(several, (all) => Condition.and(...all)),
    Arbitrary.map(several, (all) => Condition.or(...all)),
  );
};

const itemPolicies = Arbitrary.map(
  Arbitrary.all([conditions(2), Arbitrary.array(conditions(1), { maxLength: 1 })]),
  ([permit, forbids]): ReadonlyArray<Policy.DeclarativePolicy> => [
    Policy.permit({ id: "permit", when: permit }),
    ...Array.map(forbids, (when) => Policy.forbid({ id: "forbid", when })),
  ],
);

const itemAttributes = (row: Item) =>
  definedKeys({
    owner: row.owner === null ? undefined : Entity.entityValue(Entity.ref("User", row.owner)),
    name: row.name ?? undefined,
    count: row.count ?? undefined,
    ratio: row.ratio ?? undefined,
    draft: row.draft ?? undefined,
    tags: row.tags ?? undefined,
    levels: row.levels ?? undefined,
    flags: row.flags ?? undefined,
  });

/** The ids of the items `keep` holds for. */
const itemIds = (keep: (row: Item) => boolean) =>
  sorted(Array.map(Array.filter(items, keep), (row) => row.id));

const listedItems = (scope: ReadScope.ReadScope) =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const where = yield* readScopeWhere(scope, {
      columns: Record.fromEntries(Array.map(ATTRIBUTES, (name) => [name, sql(name)] as const)),
    });
    const rows = yield* sql<{ readonly id: string }>`SELECT id FROM items WHERE ${where}`;

    return sorted(Array.map(rows, (row) => row.id));
  });

describe("read scopes over generated conditions", () => {
  it.effect.prop(
    "list what the kernel allows, in memory, on PostgreSQL and on SQLite",
    [itemPolicies],
    ([generated]) =>
      Effect.gen(function* () {
        const viewer = Entity.entity(Entity.ref("User", "ada"));
        const result = ReadScope.compile(generated, itemBinding, {
          principal: viewer.ref,
          action: read,
          slice: Entity.slice([viewer]),
        });
        assert(Predicate.isTagged(result, "Exact"), result._tag);
        const expected = itemIds((row) => {
          const item = Entity.entity(Entity.ref("Item", row.id), {
            attributes: itemAttributes(row),
          });
          return Policy.decidePure(
            generated,
            Policy.request({ principal: viewer.ref, action: read, resource: item.ref }),
            Entity.slice([viewer, item]),
          ).allowed;
        });
        expect(itemIds((row) => ReadScope.matches(result.scope, { ...row }))).toEqual(expected);
        expect(yield* Effect.provide(listedItems(result.scope), pg)).toEqual(expected);
        expect(yield* Effect.provide(listedItems(result.scope), sqlite)).toEqual(expected);
      }),
    { timeout: SETUP_TIMEOUT, arbitrary: { seed: 1331, runs: 1000 } },
  );
});
