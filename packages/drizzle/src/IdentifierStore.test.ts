/**
 * The drizzle `IdentifierStore` exercised against a real PostgreSQL engine
 * (PGlite — Postgres compiled to WASM, in-process, no server), so `RETURNING`
 * and the `(type, value)` unique-index violation behave exactly as they do in
 * production.
 */

import type { PGlite } from "@electric-sql/pglite";
import { drizzle } from "drizzle-orm/pglite";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { assert, afterAll, beforeAll, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import { conformance } from "@thomasfosterau/effect-auth-adapter-testing/Conformance";
import { databaseLayer } from "./Database.ts";
import { layer as identifierStoreLayer } from "./IdentifierStore.ts";
import { tables } from "./PgSchema.ts";
import { identifierStoreContract } from "@thomasfosterau/effect-auth-adapter-testing/IdentifierStoreContract";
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

/** Run `build`'s program against the identifier store on the file's database. */
const runWithDatabase = <A, E>(
  build: () => Effect.Effect<A, E, Auth.Identifier.IdentifierStore>,
): Promise<A> =>
  Effect.runPromise(
    build().pipe(
      Effect.provide(
        identifierStoreLayer(tables).pipe(Layer.provide(databaseLayer(drizzle({ client })))),
      ),
    ),
  );

const at = (offsetMs: number): DateTime.Utc =>
  DateTime.add(DateTime.makeUnsafe("2026-01-01T00:00:00.000Z"), { milliseconds: offsetMs });

const identifier = (
  overrides: Partial<Auth.Identifier.Identifier> = {},
): Auth.Identifier.Identifier => ({
  id: "identifier-1",
  userId: "user-1",
  type: "email",
  value: "ada@example.com",
  verified: false,
  createdAt: at(0),
  ...overrides,
});

describe("IdentifierStore", () => {
  it.effect("creates and resolves identifiers by (type, value)", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runWithDatabase(() =>
          Effect.gen(function* () {
            const store = yield* Auth.Identifier.IdentifierStore;
            const created = yield* store.create(identifier());
            yield* store.create(
              identifier({
                id: "identifier-2",
                type: "username",
                value: "ada",
                createdAt: at(1000),
              }),
            );

            return {
              created,
              byEmail: yield* store.getByValue("email", "ada@example.com"),
              byUsername: yield* store.getByValue("username", "ada"),
              // Same value, different type — the unique key is the pair.
              crossType: yield* store.getByValue("phone", "ada@example.com"),
              missing: yield* store.getByValue("email", "nobody@example.com"),
            };
          }),
        ),
      );

      expect(result.created).toEqual(identifier());
      expect(result.byEmail).toEqual(Option.some(identifier()));
      expect(Option.exists(result.byEmail, (found) => "verifiedAt" in found)).toBe(false);
      expect(Option.getOrUndefined(result.byUsername)?.id).toBe("identifier-2");
      expect(Option.isNone(result.crossType)).toBe(true);
      expect(Option.isNone(result.missing)).toBe(true);
    }),
  );

  it.effect(
    "rejects a duplicate (type, value) with AuthError, which claimIdentifier reads as taken",
    () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          runWithDatabase(() =>
            Effect.gen(function* () {
              const store = yield* Auth.Identifier.IdentifierStore;
              yield* store.create(identifier());

              // The unique index rejects the losing INSERT; the store surfaces it as
              // an AuthError carrying the driver error as `cause`.
              const duplicate = yield* Effect.flip(
                store.create(identifier({ id: "identifier-2", userId: "user-2" })),
              );
              // claimIdentifier re-reads the pair and reports a conflict instead.
              const claim = yield* Effect.flip(
                Auth.Identifier.claimIdentifier(
                  store,
                  identifier({ id: "identifier-3", userId: "user-2" }),
                ),
              );
              // A free pair still claims cleanly after the rejection.
              const free = yield* Auth.Identifier.claimIdentifier(
                store,
                identifier({ id: "identifier-4", userId: "user-2", value: "grace@example.com" }),
              );

              return {
                duplicate,
                claim,
                free,
                owner: yield* store.getByValue("email", "ada@example.com"),
              };
            }),
          ),
        );

        expect(result.duplicate._tag).toBe("AuthError");
        expect(result.duplicate.message).toBe("drizzle identifier.create failed");
        expect(result.duplicate.cause).toBeDefined();

        expect(result.claim._tag).toBe("IdentifierTakenError");
        assert.instanceOf(result.claim, Auth.Identifier.IdentifierTakenError);
        expect(result.claim.identifierType).toBe("email");

        expect(result.free.id).toBe("identifier-4");
        // The loser never overwrote the original owner.
        expect(Option.getOrUndefined(result.owner)?.userId).toBe("user-1");
      }),
  );

  it.effect("lists a user's identifiers by createdAt ascending", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runWithDatabase(() =>
          Effect.gen(function* () {
            const store = yield* Auth.Identifier.IdentifierStore;
            yield* store.create(
              identifier({ id: "third", value: "c@example.com", createdAt: at(3000) }),
            );
            yield* store.create(
              identifier({ id: "first", value: "a@example.com", createdAt: at(1000) }),
            );
            yield* store.create(
              identifier({ id: "second", value: "b@example.com", createdAt: at(2000) }),
            );
            yield* store.create(
              identifier({ id: "other", userId: "user-2", value: "z@example.com" }),
            );

            return {
              listed: yield* store.listByUser("user-1"),
              none: yield* store.listByUser("ghost"),
            };
          }),
        ),
      );

      expect(result.listed.map((row) => row.id)).toEqual(["first", "second", "third"]);
      expect(result.none).toEqual([]);
    }),
  );

  it.effect("setVerified stamps the timestamp and returns null for an unknown id", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runWithDatabase(() =>
          Effect.gen(function* () {
            const store = yield* Auth.Identifier.IdentifierStore;
            yield* store.create(identifier());
            const verified = yield* store.setVerified("identifier-1", at(9000));

            return {
              verified,
              reloaded: yield* store.getByValue("email", "ada@example.com"),
              unknown: yield* store.setVerified("ghost", at(9000)),
            };
          }),
        ),
      );

      expect(Option.getOrUndefined(result.verified)?.verified).toBe(true);
      expect(Option.getOrUndefined(result.verified)?.verifiedAt).toEqual(at(9000));
      expect(Option.getOrUndefined(result.reloaded)?.verified).toBe(true);
      expect(Option.getOrUndefined(result.reloaded)?.verifiedAt).toEqual(at(9000));
      expect(Option.isNone(result.unknown)).toBe(true);
    }),
  );

  it.effect("deletes one identifier or every identifier of a user, no-op when absent", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runWithDatabase(() =>
          Effect.gen(function* () {
            const store = yield* Auth.Identifier.IdentifierStore;
            yield* store.create(identifier({ id: "email-1" }));
            yield* store.create(identifier({ id: "user-name", type: "username", value: "ada" }));
            yield* store.create(
              identifier({ id: "kept", userId: "user-2", value: "z@example.com" }),
            );

            yield* store.delete("email-1");
            yield* store.delete("never-existed");
            const afterSingle = yield* store.listByUser("user-1");

            yield* store.deleteByUser("user-1");
            yield* store.deleteByUser("ghost");

            return {
              afterSingle,
              afterBulk: yield* store.listByUser("user-1"),
              kept: yield* store.listByUser("user-2"),
            };
          }),
        ),
      );

      expect(result.afterSingle.map((row) => row.id)).toEqual(["user-name"]);
      expect(result.afterBulk).toEqual([]);
      expect(result.kept.map((row) => row.id)).toEqual(["kept"]);
    }),
  );
});

// The same contract the single-table store runs: the multi-identifier
// store is the reference the shared assertions were written against.
identifierStoreContract("IdentifierStore (multi-identifier)", {
  run: runWithDatabase,
  seedUsers: async () => {},
});

// The core's published IdentifierStore suite, over the same store.
conformance("IdentifierStore (multi-identifier)", Testing.identifierStoreConformance(), (effect) =>
  runWithDatabase(() => effect),
);
