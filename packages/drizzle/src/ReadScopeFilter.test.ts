/**
 * `readScopeFilter` against real engines: PostgreSQL (PGlite) and SQLite
 * (better-sqlite3) list exactly the rows the kernel's `Policy.decidePure`
 * allows, for a clearance, compartments and releasability policy set over
 * array columns, NULL and empty arrays included. MySQL has no engine here,
 * so its array SQL is pinned as text.
 */
import type { PGlite } from "@electric-sql/pglite";
import Database from "better-sqlite3";
import { sql, type SQL } from "drizzle-orm";
import { drizzle as sqliteDrizzle } from "drizzle-orm/better-sqlite3";
import { MySqlDialect } from "drizzle-orm/mysql-core";
import { integer as pgInteger, pgTable, text as pgText } from "drizzle-orm/pg-core";
import { drizzle as pgDrizzle } from "drizzle-orm/pglite";
import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";
import * as Array from "effect/Array";
import * as Order from "effect/Order";
import * as Predicate from "effect/Predicate";
import * as Schema from "effect/Schema";
import { afterAll, assert, beforeAll, describe, expect, it } from "vite-plus/test";
import * as Auth from "@thomasfosterau/effect-auth";
import { readScopeFilter } from "./ReadScopeFilter.ts";
import { migratedPglite } from "./testing/PgliteTemplate.ts";

const { Condition, Entity, Policy, ReadScope } = Auth;

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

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

const binding: Auth.ReadScope.Binding = {
  resourceType: "Document",
  attributes: {
    classification: "Integer",
    compartments: { array: "Text" },
    releasableTo: { array: "Text" },
  },
};

const resource = (name: string) => Condition.attr("resource", name);
const principal = (name: string) => Condition.attr("principal", name);

const policies: ReadonlyArray<Auth.Policy.DeclarativePolicy> = [
  Policy.permit({
    id: "need-to-know",
    resource: Policy.isType("Document"),
    when: Condition.and(
      Condition.lte(resource("classification"), principal("clearance")),
      Condition.containsAll(principal("compartments"), resource("compartments")),
      Condition.containsAny(resource("releasableTo"), principal("citizenships")),
    ),
  }),
  Policy.permit({
    id: "open",
    resource: Policy.isType("Document"),
    when: Condition.and(
      Condition.contains(Condition.lit([1]), resource("classification")),
      Condition.containsAll(Condition.lit(["AUS", "USA"]), resource("releasableTo")),
    ),
  }),
  Policy.forbid({
    id: "quarantine",
    resource: Policy.isType("Document"),
    when: Condition.contains(resource("compartments"), Condition.lit("C")),
  }),
];

const viewers: ReadonlyArray<Auth.Entity.Entity> = [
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
  // Numbers an INTEGER column cannot hold.
  Entity.entity(Entity.ref("User", "fractional"), {
    attributes: { clearance: 1.5, compartments: ["A"], citizenships: ["AUS"] },
  }),
  Entity.entity(Entity.ref("User", "beyond-int4"), {
    attributes: { clearance: 3_000_000_000, compartments: ["A"], citizenships: ["AUS"] },
  }),
];

const read = Entity.ref("Action", "read");

const compiled = (viewer: Auth.Entity.Entity): Auth.ReadScope.ReadScope => {
  const result = ReadScope.compile(policies, binding, {
    principal: viewer.ref,
    action: read,
    slice: Entity.slice([viewer]),
  });
  assert(Predicate.isTagged(result, "Exact"));
  return result.scope;
};

const sorted = (ids: ReadonlyArray<string>) => Array.sort(ids, Order.String);

const kernel = (viewer: Auth.Entity.Entity) =>
  sorted(
    Array.map(
      Array.filter(corpus, (row) => {
        const attributes: Record<string, Auth.Entity.AttributeValue> = {};
        if (row.classification !== null) attributes["classification"] = row.classification;
        if (row.compartments !== null) attributes["compartments"] = row.compartments;
        if (row.releasableTo !== null) attributes["releasableTo"] = row.releasableTo;
        const document = Entity.entity(Entity.ref("Document", row.id), { attributes });
        return Policy.decidePure(
          policies,
          Policy.request({ principal: viewer.ref, action: read, resource: document.ref }),
          Entity.slice([viewer, document]),
        ).allowed;
      }),
      (row) => row.id,
    ),
  );

const json = (value: ReadonlyArray<string | null> | null) =>
  value === null ? null : encodeJson(value);

const pgDocuments = pgTable("documents", {
  id: pgText("id").primaryKey(),
  classification: pgInteger("classification"),
  compartments: pgText("compartments"),
  releasableTo: pgText("releasable_to"),
});
const sqliteDocuments = sqliteTable("documents", {
  id: text("id").primaryKey(),
  classification: integer("classification"),
  compartments: text("compartments"),
  releasableTo: text("releasable_to"),
});

let pglite: PGlite;
let pgDb: ReturnType<typeof pgDrizzle>;
let sqliteDb: ReturnType<typeof sqliteDrizzle>;

beforeAll(async () => {
  pglite = await migratedPglite();
  pgDb = pgDrizzle({ client: pglite });
  await pglite.exec(
    "CREATE TABLE documents (id TEXT PRIMARY KEY, classification INTEGER, compartments TEXT, releasable_to TEXT)",
  );
  const rows = Array.map(corpus, (row) => ({
    id: row.id,
    classification: row.classification,
    compartments: json(row.compartments),
    releasableTo: json(row.releasableTo),
  }));
  await pgDb.insert(pgDocuments).values(rows);
  const sqlite = new Database(":memory:");
  sqlite.exec(
    "CREATE TABLE documents (id TEXT PRIMARY KEY, classification INTEGER, compartments TEXT, releasable_to TEXT)",
  );
  sqliteDb = sqliteDrizzle({ client: sqlite });
  sqliteDb.insert(sqliteDocuments).values(rows).run();
}, 60_000);

afterAll(async () => {
  await pglite?.close();
});

const viewerCases = viewers.map((viewer) => [viewer.ref.id, viewer] as const);

describe("readScopeFilter over array columns", () => {
  it.each(viewerCases)("lists what the kernel allows on PostgreSQL, for %s", async (_, viewer) => {
    const where = readScopeFilter({
      dialect: "pg",
      columns: {
        classification: pgDocuments.classification,
        compartments: pgDocuments.compartments,
        releasableTo: pgDocuments.releasableTo,
      },
    })(compiled(viewer));
    const rows = await pgDb.select({ id: pgDocuments.id }).from(pgDocuments).where(where);
    expect(sorted(Array.map(rows, (row) => row.id))).toEqual(kernel(viewer));
  });

  it.each(viewerCases)("lists what the kernel allows on SQLite, for %s", (_, viewer) => {
    const where = readScopeFilter({
      dialect: "sqlite",
      columns: {
        classification: sqliteDocuments.classification,
        compartments: sqliteDocuments.compartments,
        releasableTo: sqliteDocuments.releasableTo,
      },
    })(compiled(viewer));
    const rows = sqliteDb
      .select({ id: sqliteDocuments.id })
      .from(sqliteDocuments)
      .where(where)
      .all();
    expect(sorted(Array.map(rows, (row) => row.id))).toEqual(kernel(viewer));
  });

  it("renders MySQL's array tests through JSON_CONTAINS and JSON_OVERLAPS", () => {
    const column = sql.identifier("compartments");
    const render = (op: Auth.ReadScope.ArrayOp["op"], values: ReadonlyArray<string>): string => {
      const where: SQL | undefined = readScopeFilter({
        dialect: "mysql",
        columns: { compartments: column },
      })({
        _tag: "Filter",
        sets: [],
        predicate: {
          _tag: "ArrayOp",
          op,
          attribute: "compartments",
          values: Array.map(values, ReadScope.text),
        },
      });
      assert(where !== undefined);
      return new MySqlDialect().sqlToQuery(where).sql;
    };
    expect(render("containsAll", ["A"])).toBe(
      "(((`compartments` is not null)) and (JSON_CONTAINS(`compartments`, CAST(? AS JSON))))",
    );
    expect(render("containsAny", ["A"])).toBe(
      "(((`compartments` is not null)) and (JSON_OVERLAPS(`compartments`, CAST(? AS JSON))))",
    );
    expect(render("within", ["A"])).toBe(
      "(((`compartments` is not null)) and (JSON_CONTAINS(CAST(? AS JSON), `compartments`)))",
    );
    expect(render("containsAny", [])).toBe("(((`compartments` is not null)) and (1 = 0))");
  });

  it("lists nothing when a scope reads a column the binding lacks", () => {
    const where = readScopeFilter({ dialect: "sqlite", columns: {} })(
      compiled(Array.getUnsafe(viewers, 0)),
    );
    expect(sqliteDb.select().from(sqliteDocuments).where(where).all()).toEqual([]);
  });
});
