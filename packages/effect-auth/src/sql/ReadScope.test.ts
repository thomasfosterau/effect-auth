/**
 * The SQL projection of a read scope, against a real Postgres (PGlite): the
 * rows `readScopeWhere` lists must be exactly the rows the core's
 * `ReadScope.matches` admits, which the core's own suite holds to the kernel's
 * `Policy.decidePure`. The corpus includes NULL columns, so the projection's
 * NULL handling is checked against the kernel's absent-attribute rule rather
 * than against SQL's three-valued logic.
 */

import type { PGlite } from "@electric-sql/pglite";
import * as PgliteClient from "@effect/sql-pglite/PgliteClient";
import * as Effect from "effect/Effect";
import * as Order from "effect/Order";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import { SqlClient } from "effect/sql";
import { afterAll, assert, beforeAll, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import { Condition, Entity, Policy, ReadScope } from "../index.ts";
import { readScopeWhere } from "./ReadScope.ts";
import { migratedPglite } from "./testing/PgliteTemplate.ts";
import { definedKeys } from "../DefinedKeys.ts";

let database: PGlite;

// Opening PGlite from the template and loading the corpus takes seconds on a
// loaded machine: more than the default 10 s hook timeout allows.
const SETUP_TIMEOUT = 60_000;

beforeAll(async () => {
  database = await migratedPglite();
  await database.exec(`
    CREATE TABLE owned (id TEXT PRIMARY KEY, owner_id TEXT, visibility TEXT, draft BOOLEAN, score INTEGER);
    CREATE TABLE follows (follower TEXT NOT NULL, followee TEXT NOT NULL);
    INSERT INTO follows VALUES ('u-other', 'u-member'), ('u-other', 'u-admin');
  `);
  // One statement for the whole corpus: five parameters per row.
  const placeholders = Array.map(corpus, (_, index) => {
    const base = index * 5;
    return `($${base + 1}, $${base + 2}, $${base + 3}, $${base + 4}, $${base + 5})`;
  }).join(", ");
  await database.query(
    `INSERT INTO owned VALUES ${placeholders}`,
    Array.flatMap(corpus, (row) => [row.id, row.owner, row.visibility, row.draft, row.score]),
  );
}, SETUP_TIMEOUT);

afterAll(async () => {
  await database?.close();
});

interface CorpusRow {
  readonly id: string;
  readonly owner: string | null;
  readonly visibility: string | null;
  readonly draft: boolean | null;
  readonly score: number | null;
}

const corpus: ReadonlyArray<CorpusRow> = Array.flatMap(
  ["u-admin", "u-member", "u-other", null],
  (owner) =>
    Array.flatMap(["public", "followers", "private", null], (visibility) =>
      Array.flatMap([false, true, null], (draft) =>
        Array.map([0, 10, null], (score) => ({
          id: `${owner ?? "none"}/${visibility ?? "none"}/${String(draft)}/${String(score)}`,
          owner,
          visibility,
          draft,
          score,
        })),
      ),
    ),
);

const followsEdge = (follower: string, owner: string): boolean =>
  follower === "u-other" && (owner === "u-member" || owner === "u-admin");

const binding: ReadScope.Binding = {
  resourceType: "Owned",
  attributes: { owner: { entity: "User" }, visibility: "Text", draft: "Boolean", score: "Integer" },
  setFacts: { follows: { attribute: "owner", set: "following" } },
};

const attr = (name: string) => Condition.attr("resource", name);
const policies: ReadonlyArray<Policy.DeclarativePolicy> = [
  Policy.permit({
    id: "public",
    resource: Policy.isType("Owned"),
    when: Condition.and(
      Condition.eq(attr("visibility"), Condition.lit("public")),
      Condition.eq(attr("draft"), Condition.lit(false)),
    ),
  }),
  Policy.permit({
    id: "owner",
    resource: Policy.isType("Owned"),
    when: Condition.eq(Condition.principal, attr("owner")),
  }),
  Policy.permit({
    id: "follower",
    resource: Policy.isType("Owned"),
    when: Condition.and(
      Condition.eq(attr("visibility"), Condition.lit("followers")),
      Condition.not(Condition.eq(attr("draft"), Condition.lit(true))),
      Condition.eq(Condition.attr("context", "follows"), Condition.lit(true)),
    ),
  }),
  Policy.permit({
    id: "moderator",
    resource: Policy.isType("Owned"),
    when: Condition.contains(Condition.lit(["moderator"]), Condition.attr("principal", "role")),
  }),
  Policy.forbid({
    id: "low-score",
    resource: Policy.isType("Owned"),
    when: Condition.lt(attr("score"), Condition.lit(5)),
  }),
];

/** Anonymous, two signed-in members, a follower, and a moderator. */
const viewers = [null, "u-admin", "u-member", "u-other", "u-moderator"] as const;

const principalOf = (viewer: string | null): Entity.Entity =>
  viewer === null
    ? Entity.entity(Entity.ref("Anonymous", "anonymous"))
    : Entity.entity(Entity.ref("User", viewer), {
        attributes: { role: viewer === "u-moderator" ? "moderator" : "member" },
      });

const compiled = (viewer: string | null): ReadScope.ReadScope => {
  const principal = principalOf(viewer);
  const result = ReadScope.compile(policies, binding, {
    principal: principal.ref,
    action: Entity.ref("Action", "read"),
    slice: Entity.slice([principal]),
  });
  assert(Predicate.isTagged(result, "Exact"));
  return result.scope;
};

/** The kernel's own decision on every corpus row: the specification. */
const kernel = (viewer: string | null) => {
  const principal = principalOf(viewer);
  return Array.sort(
    Array.map(
      Array.filter(corpus, (row) => {
        const resource = Entity.entity(Entity.ref("Owned", row.id), {
          attributes: {
            ...definedKeys({
              owner:
                row.owner !== null ? Entity.entityValue(Entity.ref("User", row.owner)) : undefined,
              visibility: row.visibility ?? undefined,
              draft: row.draft ?? undefined,
              score: row.score ?? undefined,
            }),
          },
        });
        return Policy.decidePure(
          policies,
          Policy.request({
            principal: principal.ref,
            action: Entity.ref("Action", "read"),
            resource: resource.ref,
            context: {
              follows: viewer !== null && row.owner !== null && followsEdge(viewer, row.owner),
            },
          }),
          Entity.slice([principal, resource]),
        ).allowed;
      }),
      (row) => row.id,
    ),
    Order.String,
  );
};

const listed = (scope: ReadScope.ReadScope, viewer: string | null, withSets: boolean) =>
  Effect.runPromise(
    Effect.gen(function* () {
      const sql = yield* SqlClient.SqlClient;
      const where = yield* readScopeWhere(scope, {
        columns: {
          owner: sql("owner_id"),
          visibility: sql("visibility"),
          draft: sql("draft"),
          score: sql("score"),
        },
        ...definedKeys({
          sets: withSets
            ? { following: sql`SELECT followee FROM follows WHERE follower = ${viewer ?? ""}` }
            : undefined,
        }),
      });
      const rows = yield* sql<{ readonly id: string }>`SELECT id FROM owned WHERE ${where}`;

      return Array.sort(
        Array.map(rows, (row) => row.id),
        Order.String,
      );
    }).pipe(Effect.provide(PgliteClient.layer({ liveClient: database }))),
  );

const expected = (scope: ReadScope.ReadScope, viewer: string | null, withSets: boolean) =>
  Array.sort(
    Array.map(
      Array.filter(corpus, (row) =>
        ReadScope.matches(
          withSets ? scope : ReadScope.withoutSets(scope, () => false),
          { owner: row.owner, visibility: row.visibility, draft: row.draft, score: row.score },
          (_set, value) =>
            viewer !== null && Predicate.isString(value) && followsEdge(viewer, value),
        ),
      ),
      (row) => row.id,
    ),
    Order.String,
  );

describe("readScopeWhere over PostgreSQL (PGlite)", () => {
  it.each(viewers)("lists exactly the rows the kernel allows, for viewer %s", async (viewer) => {
    const scope = compiled(viewer);
    const rows = await listed(scope, viewer, true);
    expect(rows).toEqual(kernel(viewer));
    expect(rows).toEqual(expected(scope, viewer, true));
  });

  it("is AllowAll-with-forbids for the moderator and a bounded filter for everyone else", () => {
    // The moderator's permit is unconditional, so only the forbid remains.
    const moderator = compiled("u-moderator");
    assert(Predicate.isTagged(moderator, "Filter"));
    expect(ReadScope.attributes(moderator.predicate)).toEqual(["score"]);
    const member = compiled("u-member");
    assert(Predicate.isTagged(member, "Filter"));
    expect(member.sets).toEqual(["following"]);
  });

  it.each(viewers)("narrows when the follow set is not provided, for viewer %s", async (viewer) => {
    const scope = compiled(viewer);
    const narrowed = await listed(scope, viewer, false);
    expect(narrowed).toEqual(expected(scope, viewer, false));
    const full = await listed(scope, viewer, true);
    expect(Array.difference(narrowed, full)).toEqual([]);
  });

  it.effect("renders a column the binding lacks as deny-all", () =>
    Effect.gen(function* () {
      const scope = compiled("u-member");
      const rows = yield* Effect.gen(function* () {
        const sql = yield* SqlClient.SqlClient;
        const where = yield* readScopeWhere(scope, { columns: { owner: sql("owner_id") } });
        return yield* sql`SELECT id FROM owned WHERE ${where}`;
      }).pipe(Effect.provide(PgliteClient.layer({ liveClient: database })));
      expect(rows).toEqual([]);
    }),
  );
});
