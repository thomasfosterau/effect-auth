/**
 * The database seam: which drizzle handles fit through it, and when the handle
 * is chosen.
 *
 * Two properties are under test that the store tests cannot see:
 *
 * 1. A drizzle **Effect driver** — `drizzle-orm/effect-postgres` and its
 *    siblings, whose built queries *are* `Effect`s — binds through
 *    `effectDatabaseLayer` and reaches the database with no Promise boundary.
 * 2. A handle supplied as an **`Effect`** is resolved once per query, in the
 *    calling fiber, so two overlapping "requests" each talk to their own
 *    connection.
 *
 * The tables are this package's ordinary `Pg.tables`: one table definition
 * serves the Promise and the Effect handles alike.
 */

import type { PGlite } from "@electric-sql/pglite";
import * as PgliteClient from "@effect/sql-pglite/PgliteClient";
import type { EffectPgDatabase } from "drizzle-orm/effect-postgres";
import { drizzle, type PgliteDatabase } from "drizzle-orm/pglite";
import * as EffectPglite from "drizzle-orm/effect-pglite";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Latch from "effect/Latch";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { afterAll, beforeAll, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "@thomasfosterau/effect-auth";
import { databaseLayer, effectDatabaseLayer, type EffectDrizzleDatabase } from "./Database.ts";
import { layer as storesLayer } from "./Layers.ts";
import { tables } from "./PgSchema.ts";
import { migratedPglite, truncateTables } from "./testing/PgliteTemplate.ts";

type StoreServices =
  | Auth.SessionStore.SessionStore
  | Auth.UserStore.UserStore
  | Auth.Identifier.IdentifierStore;

const at = (offsetMs: number): DateTime.Utc =>
  DateTime.add(DateTime.makeUnsafe("2026-01-01T00:00:00.000Z"), { milliseconds: offsetMs });

const date = (offsetMs: number): Date => DateTime.toDateUtc(at(offsetMs));

const makeSession = (id: string, userId: string): Auth.Types.Session => ({
  id,
  userId,
  expiresAt: at(60_000),
  createdAt: at(0),
  lastActivityAt: at(0),
  attributes: {},
});

// ---------------------------------------------------------------------------
// Type-level: what each door accepts
// ---------------------------------------------------------------------------

/**
 * Never called — every line here is a compile-time assertion, checked by the
 * package's `tsc --noEmit -p tsconfig.test.json` run.
 */
const doorAccepts = (
  effectPg: EffectPgDatabase,
  promisePg: PgliteDatabase,
): ReadonlyArray<unknown> => [
  // A real `drizzle-orm/effect-postgres` handle fits the Effect door.
  effectDatabaseLayer(effectPg),
  effectDatabaseLayer(Effect.succeed<EffectDrizzleDatabase>(effectPg)),
  // The Promise-shaped door still takes a handle, and now also an Effect of one.
  databaseLayer(promisePg),
  databaseLayer(Effect.succeed(promisePg)),
];

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/**
 * The file's shared in-memory Postgres instance, emptied before each test: the
 * Effect-driver test borrows it, and the overlapping-requests suite uses it as
 * the empty default its reference falls back to. It is a separate PGlite
 * instance with its own Postgres backend, started from the run's migrated
 * template rather than from `initdb`.
 *
 * Each instance is opened in a hook of its own, never three in one hook: a
 * PGlite boot is the costly part on a loaded machine, and three boots in one
 * hook ran past Vitest's 10 s default hook timeout.
 */
let primary: PGlite;

beforeAll(async () => {
  primary = await migratedPglite();
});

afterAll(async () => {
  await primary?.close();
});

beforeEach(async () => {
  await truncateTables(primary);
});

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("databaseLayer doors", () => {
  it("accepts each documented handle shape", () => {
    expect(Predicate.isFunction(doorAccepts)).toBe(true);
  });

  it.effect("binds a drizzle Effect driver, with no Promise boundary", () =>
    Effect.gen(function* () {
      /**
       * Every query the stores issue on this handle is a drizzle `Effect`; if the
       * seam still insisted on a `Promise`, `run` would reject the value rather
       * than run it, and none of the assertions below would be reachable.
       */

      const result = yield* Effect.gen(function* () {
        const db = yield* EffectPglite.make();

        return yield* Effect.gen(function* () {
          const sessions = yield* Auth.SessionStore.SessionStore;
          const created = yield* sessions.create(makeSession("effect-driver", "user-1"));
          const read = yield* sessions.get("effect-driver");
          yield* sessions.delete("effect-driver");

          return { created, read, afterDelete: yield* sessions.get("effect-driver") };
        }).pipe(Effect.provide(storesLayer(tables).pipe(Layer.provide(effectDatabaseLayer(db)))));
      }).pipe(
        Effect.provide(
          Layer.mergeAll(
            EffectPglite.DefaultServices,
            // The file's migrated instance, which the client borrows and leaves
            // open.
            PgliteClient.layer({ liveClient: primary }),
          ),
        ),
      );

      expect(result.created.id).toBe("effect-driver");
      expect(result.read).toEqual(Option.some(makeSession("effect-driver", "user-1")));
      expect(Option.isNone(result.afterDelete)).toBe(true);
    }),
  );
});

const seed = async (db: PgliteDatabase, userId: string): Promise<void> => {
  await db
    .insert(tables.sessions)
    .values({
      ...makeSession("shared", userId),
      expiresAt: date(60_000),
      createdAt: date(0),
      lastActivityAt: date(0),
    })
    .execute();
};

describe("overlapping requests", () => {
  /**
   * One instance per "request", each opened in a hook of its own, so that a
   * hook boots one database and the two requests stay independent.
   */
  let first: PGlite;
  let second: PGlite;

  beforeAll(async () => {
    first = await migratedPglite();
  });

  beforeAll(async () => {
    second = await migratedPglite();
  });

  afterAll(async () => {
    await Promise.all([first?.close(), second?.close()]);
  });

  beforeEach(async () => {
    await Promise.all([first, second].map(truncateTables));
  });

  it.effect(
    "resolves an Effect-supplied handle per query, so overlapping requests stay on their own connection",
    () =>
      Effect.gen(function* () {
        // Three databases: one per "request", plus the default the reference falls
        // back to. The default holds no rows at all, so a handle that leaked out of
        // its request would read `null` and fail the assertions loudly.
        const fallbackDb = drizzle({ client: primary });
        const firstDb = drizzle({ client: first });
        const secondDb = drizzle({ client: second });

        const RequestDatabase: Context.Reference<PgliteDatabase> =
          Context.Reference<PgliteDatabase>("test/RequestDatabase", {
            defaultValue: () => fallbackDb,
          });

        // One store layer, built once, shared by both requests: the handle is not
        // in it.
        const stores = storesLayer(tables).pipe(Layer.provide(databaseLayer(RequestDatabase)));
        yield* Effect.promise(() => seed(firstDb, "first-request"));
        yield* Effect.promise(() => seed(secondDb, "second-request"));

        const request = (
          db: PgliteDatabase,
          arrived: Latch.Latch,
          other: Latch.Latch,
        ): Effect.Effect<
          ReadonlyArray<Option.Option<Auth.Types.Session>>,
          Auth.Errors.AuthError,
          StoreServices
        > =>
          Effect.gen(function* () {
            const sessions = yield* Auth.SessionStore.SessionStore;
            const before = yield* sessions.get("shared");
            yield* Latch.open(arrived);
            yield* other.await;
            const after = yield* sessions.get("shared");

            return [before, after];
          }).pipe(Effect.provide(Context.make(RequestDatabase, db)));

        const [firstReads, secondReads] = yield* Effect.gen(function* () {
          // Each request reads, waits for the other to have read too, then reads
          // again — so the two are provably in flight at the same time.
          const firstHasRead = yield* Latch.make(false);
          const secondHasRead = yield* Latch.make(false);

          return yield* Effect.all(
            [
              request(firstDb, firstHasRead, secondHasRead),
              request(secondDb, secondHasRead, firstHasRead),
            ],
            { concurrency: "unbounded" },
          );
        }).pipe(Effect.provide(stores));

        expect(firstReads.map((session) => Option.getOrUndefined(session)?.userId)).toEqual([
          "first-request",
          "first-request",
        ]);
        expect(secondReads.map((session) => Option.getOrUndefined(session)?.userId)).toEqual([
          "second-request",
          "second-request",
        ]);
      }),
  );
});
