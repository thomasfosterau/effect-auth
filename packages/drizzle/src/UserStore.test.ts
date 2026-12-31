/**
 * The drizzle `UserStore` exercised against a real PostgreSQL engine (PGlite —
 * Postgres compiled to WASM, in-process, no server), so `jsonb` and
 * `timestamptz` behave exactly as they do in production.
 */

import type { PGlite } from "@electric-sql/pglite";
import { drizzle, type PgliteDatabase } from "drizzle-orm/pglite";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { afterAll, beforeAll, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import { conformance } from "@thomasfosterau/effect-auth-adapter-testing/Conformance";
import { databaseLayer } from "./Database.ts";
import { type Tables, tables } from "./PgSchema.ts";
import { layer as userStoreLayer } from "./UserStore.ts";
import { migratedPglite, truncateTables } from "./testing/PgliteTemplate.ts";

/**
 * The file's one in-memory Postgres, opened from the run's migrated template
 * and emptied before each test.
 */
let client: PGlite;

beforeAll(async () => {
  client = await migratedPglite();
});

afterAll(async () => {
  await client?.close();
});

beforeEach(async () => {
  await truncateTables(client);
});

/** Run `build`'s program against the user store on the file's database. */
const runWithDatabase = <A, E>(
  build: (db: PgliteDatabase) => Effect.Effect<A, E, Auth.UserStore.UserStore>,
): Promise<A> => {
  const db = drizzle({ client });
  return Effect.runPromise(
    build(db).pipe(Effect.provide(userStoreLayer(tables).pipe(Layer.provide(databaseLayer(db))))),
  );
};

const at = (offsetMs: number): DateTime.Utc =>
  DateTime.add(DateTime.makeUnsafe("2026-01-01T00:00:00.000Z"), { milliseconds: offsetMs });

const date = (offsetMs: number): Date => DateTime.toDateUtc(at(offsetMs));

/** Insert a user row directly — `UserStore` is read-only by contract. */
const seedUser = (
  db: PgliteDatabase,
  row: Partial<Tables["users"]["$inferInsert"]> = {},
): Effect.Effect<string> =>
  Effect.orDie(
    Effect.tryPromise({
      try: async () => {
        const id = row.id ?? "user-1";
        await db
          .insert(tables.users)
          .values({
            id,
            name: null,
            image: null,
            passwordHash: null,
            attributes: {},
            createdAt: date(0),
            updatedAt: date(0),
            ...row,
          })
          .execute();
        return id;
      },
      catch: (cause) => new Auth.Errors.AuthError({ message: "test setup failed", cause }),
    }),
  );

describe("UserStore", () => {
  it.effect("maps rows to users, omitting absent optional fields", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runWithDatabase((db) =>
          Effect.gen(function* () {
            yield* seedUser(db, {
              id: "full",
              name: "Ada",
              image: "https://example.com/a.png",
              attributes: { plan: "pro", flags: { beta: true } },
              createdAt: date(0),
              updatedAt: date(5000),
            });
            yield* seedUser(db, { id: "bare" });

            const store = yield* Auth.UserStore.UserStore;

            return {
              full: yield* store.get("full"),
              bare: yield* store.get("bare"),
              missing: yield* store.get("ghost"),
            };
          }),
        ),
      );

      expect(result.full).toEqual(
        Option.some({
          id: "full",
          name: "Ada",
          image: "https://example.com/a.png",
          createdAt: at(0),
          updatedAt: at(5000),
          attributes: { plan: "pro", flags: { beta: true } },
        }),
      );
      expect(result.bare).toEqual(
        Option.some({
          id: "bare",
          createdAt: at(0),
          updatedAt: at(0),
          attributes: {},
        }),
      );
      expect(Option.exists(result.bare, (found) => "name" in found)).toBe(false);
      expect(Option.exists(result.bare, (found) => "image" in found)).toBe(false);
      expect(Option.isNone(result.missing)).toBe(true);
    }),
  );
});

// The core's published UserStore suite: it writes its users straight into the
// table, as the application's own user writer would.
conformance(
  "PostgreSQL",
  Testing.userStoreConformance({
    seedUser: (user) =>
      Effect.tryPromise({
        try: () =>
          drizzle({ client })
            .insert(tables.users)
            .values({
              id: user.id,
              name: user.name ?? null,
              image: user.image ?? null,
              passwordHash: null,
              attributes: user.attributes,
              createdAt: DateTime.toDateUtc(user.createdAt),
              updatedAt: DateTime.toDateUtc(user.updatedAt),
            })
            .execute(),
        catch: (cause) => new Auth.Errors.AuthError({ message: "test setup failed", cause }),
      }).pipe(Effect.orDie),
  }),
  (effect) => runWithDatabase(() => effect),
);
