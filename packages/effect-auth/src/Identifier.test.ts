import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import { KeyValueStore } from "effect/persistence";
import { readdir, readFile } from "node:fs/promises";
import * as path from "node:path";
import {
  IdentifierStore,
  claimIdentifier,
  lookupIdentifier,
  findIdentifierOwner,
  resolveUserByIdentifier,
  type Identifier,
  makeIdentifier,
  memoryIdentifierStore,
  primaryEmail,
  primaryEmailValue,
  replaceIdentifier,
} from "./Identifier.ts";
import { IdentifierStoreKV } from "./KeyValueStores.ts";
import { looseCollationIdentifierStore } from "./testing/LooseCollation.ts";

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

const testLayer = () => IdentifierStoreKV.pipe(Layer.provide(KeyValueStore.layerMemory));

const run = <A, E>(effect: Effect.Effect<A, E, IdentifierStore>): Promise<A> =>
  Effect.runPromise(effect.pipe(Effect.provide(testLayer())));

const now = DateTime.makeUnsafe("2026-07-04T00:00:00.000Z");

const mkIdentifier = (overrides: Partial<Identifier> = {}): Identifier => ({
  id: "id-1",
  userId: "user-1",
  type: "email",
  value: "alice@example.com",
  verified: false,
  createdAt: now,
  ...overrides,
});

// ---------------------------------------------------------------------------
// IdentifierStoreKV — create / getByValue / listByUser
// ---------------------------------------------------------------------------

describe("IdentifierStoreKV", () => {
  it.effect("create and getByValue roundtrip", () =>
    Effect.gen(function* () {
      const identifier = mkIdentifier();
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            yield* store.create(identifier);
            return yield* store.getByValue("email", "alice@example.com");
          }),
        ),
      );
      expect(Option.isNone(result)).toBe(false);
      expect(Option.getOrUndefined(result)?.id).toBe("id-1");
      expect(Option.getOrUndefined(result)?.userId).toBe("user-1");
      expect(Option.getOrUndefined(result)?.type).toBe("email");
      expect(Option.getOrUndefined(result)?.value).toBe("alice@example.com");
      expect(Option.getOrUndefined(result)?.verified).toBe(false);
      expect(Option.getOrUndefined(result)?.createdAt).toEqual(now);
    }),
  );

  it.effect("getByValue returns null for unknown (type, value)", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            return yield* store.getByValue("email", "unknown@example.com");
          }),
        ),
      );
      expect(Option.isNone(result)).toBe(true);
    }),
  );

  it.effect("listByUser returns empty array for unknown user", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            return yield* store.listByUser("no-such-user");
          }),
        ),
      );
      expect(result).toEqual([]);
    }),
  );

  it.effect("listByUser returns all identifiers for a user sorted by createdAt", () =>
    Effect.gen(function* () {
      const firstMkIdentifierResult = mkIdentifier({
        id: "id-email",
        type: "email",
        value: "alice@example.com",
        createdAt: DateTime.makeUnsafe("2026-07-04T01:00:00.000Z"),
      });
      const secondMkIdentifierResult = mkIdentifier({
        id: "id-username",
        type: "username",
        value: "alice",
        createdAt: DateTime.makeUnsafe("2026-07-04T02:00:00.000Z"),
      });
      const thirdMkIdentifierResult = mkIdentifier({
        id: "id-phone",
        type: "phone",
        value: "+61400000000",
        createdAt: DateTime.makeUnsafe("2026-07-04T00:30:00.000Z"),
      });
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            yield* store.create(firstMkIdentifierResult);
            yield* store.create(secondMkIdentifierResult);
            yield* store.create(thirdMkIdentifierResult);
            return yield* store.listByUser("user-1");
          }),
        ),
      );
      expect(result).toHaveLength(3);
      // ordered by createdAt ascending
      expect(result[0]?.id).toBe("id-phone");
      expect(result[1]?.id).toBe("id-email");
      expect(result[2]?.id).toBe("id-username");
    }),
  );

  it.effect("listByUser only returns identifiers for the requested user", () =>
    Effect.gen(function* () {
      const firstMkIdentifierResult = mkIdentifier({
        id: "id-u1",
        userId: "user-1",
        value: "a@example.com",
      });
      const secondMkIdentifierResult = mkIdentifier({
        id: "id-u2",
        userId: "user-2",
        value: "b@example.com",
      });
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            yield* store.create(firstMkIdentifierResult);
            yield* store.create(secondMkIdentifierResult);
            return yield* store.listByUser("user-1");
          }),
        ),
      );
      expect(result).toHaveLength(1);
      expect(result[0]?.id).toBe("id-u1");
    }),
  );

  // -------------------------------------------------------------------------
  // setVerified
  // -------------------------------------------------------------------------

  it.effect("setVerified marks an identifier as verified and records verifiedAt", () =>
    Effect.gen(function* () {
      const identifier = mkIdentifier();
      const verifiedAt = DateTime.makeUnsafe("2026-07-04T12:00:00.000Z");
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            yield* store.create(identifier);
            return yield* store.setVerified("id-1", verifiedAt);
          }),
        ),
      );
      expect(Option.isNone(result)).toBe(false);
      expect(Option.getOrUndefined(result)?.verified).toBe(true);
      expect(Option.getOrUndefined(result)?.verifiedAt).toEqual(verifiedAt);
    }),
  );

  it.effect("setVerified returns null for unknown id", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            return yield* store.setVerified("no-such-id", yield* DateTime.now);
          }),
        ),
      );
      expect(Option.isNone(result)).toBe(true);
    }),
  );

  it.effect("setVerified preserves the updated record in getByValue", () =>
    Effect.gen(function* () {
      const identifier = mkIdentifier();
      const verifiedAt = DateTime.makeUnsafe("2026-07-04T12:00:00.000Z");
      const fetched = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            yield* store.create(identifier);
            yield* store.setVerified("id-1", verifiedAt);
            return yield* store.getByValue("email", "alice@example.com");
          }),
        ),
      );
      expect(Option.getOrUndefined(fetched)?.verified).toBe(true);
      expect(Option.getOrUndefined(fetched)?.verifiedAt).toEqual(verifiedAt);
    }),
  );

  // -------------------------------------------------------------------------
  // delete
  // -------------------------------------------------------------------------

  it.effect("delete removes a single identifier and clears indexes", () =>
    Effect.gen(function* () {
      const identifier = mkIdentifier();
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            yield* store.create(identifier);
            yield* store.delete("id-1");
            const byValue = yield* store.getByValue("email", "alice@example.com");
            const byUser = yield* store.listByUser("user-1");

            return { byValue, byUser };
          }),
        ),
      );
      expect(Option.isNone(result.byValue)).toBe(true);
      expect(result.byUser).toHaveLength(0);
    }),
  );

  it.effect("delete is a no-op for unknown id", () =>
    Effect.promise(() =>
      expect(
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            return yield* store.delete("no-such-id");
          }),
        ),
      ).resolves.toBeUndefined(),
    ),
  );

  // -------------------------------------------------------------------------
  // deleteByUser
  // -------------------------------------------------------------------------

  it.effect("deleteByUser removes all identifiers for a user", () =>
    Effect.gen(function* () {
      const firstMkIdentifierResult = mkIdentifier({ id: "id-1", value: "a@example.com" });
      const secondMkIdentifierResult = mkIdentifier({
        id: "id-2",
        type: "username",
        value: "alice",
      });
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            yield* store.create(firstMkIdentifierResult);
            yield* store.create(secondMkIdentifierResult);
            yield* store.deleteByUser("user-1");
            const byUser = yield* store.listByUser("user-1");
            const byEmail = yield* store.getByValue("email", "a@example.com");
            const byUsername = yield* store.getByValue("username", "alice");

            return { byUser, byEmail, byUsername };
          }),
        ),
      );
      expect(result.byUser).toHaveLength(0);
      expect(Option.isNone(result.byEmail)).toBe(true);
      expect(Option.isNone(result.byUsername)).toBe(true);
    }),
  );

  it.effect("deleteByUser does not affect other users", () =>
    Effect.gen(function* () {
      const firstMkIdentifierResult = mkIdentifier({
        id: "id-u1",
        userId: "user-1",
        value: "a@example.com",
      });
      const secondMkIdentifierResult = mkIdentifier({
        id: "id-u2",
        userId: "user-2",
        value: "b@example.com",
      });
      const result = yield* Effect.promise(() =>
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            yield* store.create(firstMkIdentifierResult);
            yield* store.create(secondMkIdentifierResult);
            yield* store.deleteByUser("user-1");
            return yield* store.listByUser("user-2");
          }),
        ),
      );
      expect(result).toHaveLength(1);
      expect(result[0]?.id).toBe("id-u2");
    }),
  );

  it.effect("deleteByUser is a no-op for unknown user", () =>
    Effect.promise(() =>
      expect(
        run(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            return yield* store.deleteByUser("no-such-user");
          }),
        ),
      ).resolves.toBeUndefined(),
    ),
  );
});

// ---------------------------------------------------------------------------
// replace — the same contract over the in-memory and KeyValueStore stores
// ---------------------------------------------------------------------------

const replaceStores: ReadonlyArray<readonly [string, () => Layer.Layer<IdentifierStore>]> = [
  ["memoryIdentifierStore", () => Layer.succeed(IdentifierStore)(memoryIdentifierStore())],
  ["IdentifierStoreKV", testLayer],
];

const emailIdentifier = (userId: string, value: string, verified = false) =>
  makeIdentifier({
    userId,
    type: "email",
    value,
    verified,
    now: DateTime.nowUnsafe(),
  });

Array.forEach(replaceStores, ([label, makeLayer]) => {
  const runOn = <A, E>(effect: Effect.Effect<A, E, IdentifierStore>) =>
    effect.pipe(Effect.provide(makeLayer()));

  describe(`${label}: replace`, () => {
    it.effect("swaps the user's identifier for the new one and releases the old value", () =>
      Effect.gen(function* () {
        const result = yield* runOn(
          Effect.gen(function* () {
            const store = yield* IdentifierStore;
            const alice = yield* store.create(emailIdentifier("user-1", "alice@example.com"));
            const replaced = yield* store.replace(
              alice,
              emailIdentifier("user-1", "alice-new@example.com", true),
            );

            return {
              replaced,
              listed: yield* store.listByUser("user-1"),
              old: yield* store.getByValue("email", "alice@example.com"),
            };
          }),
        );
        expect(Option.getOrUndefined(result.replaced)?.value).toBe("alice-new@example.com");
        expect(result.listed.map((item) => [item.value, item.verified])).toEqual([
          ["alice-new@example.com", true],
        ]);
        expect(Option.isNone(result.old)).toBe(true);
      }),
    );

    it.effect(
      "refuses a value another user holds with AuthError (IdentifierTakenError through replaceIdentifier) and keeps the old one",
      () =>
        Effect.gen(function* () {
          const result = yield* runOn(
            Effect.gen(function* () {
              const store = yield* IdentifierStore;
              const alice = yield* store.create(
                emailIdentifier("user-1", "alice@example.com", true),
              );
              yield* store.create(emailIdentifier("user-2", "bob@example.com"));

              return {
                refused: yield* Effect.flip(
                  store.replace(alice, emailIdentifier("user-1", "bob@example.com")),
                ),
                taken: yield* Effect.flip(
                  replaceIdentifier(store, alice, emailIdentifier("user-1", "bob@example.com")),
                ),
                listed: yield* store.listByUser("user-1"),
                bob: yield* store.getByValue("email", "bob@example.com"),
              };
            }),
          );
          expect(result.refused._tag).toBe("AuthError");
          expect(result.taken._tag).toBe("IdentifierTakenError");
          expect(result.listed.map((item) => [item.value, item.verified])).toEqual([
            ["alice@example.com", true],
          ]);
          expect(Option.getOrUndefined(result.bob)?.userId).toBe("user-2");
        }),
    );

    it.effect(
      "resolves to null for an identifier the user no longer holds (IdentifierNotFoundError through replaceIdentifier), writing nothing",
      () =>
        Effect.gen(function* () {
          const result = yield* runOn(
            Effect.gen(function* () {
              const store = yield* IdentifierStore;
              const alice = yield* store.create(emailIdentifier("user-1", "alice@example.com"));

              const stale = { ...alice, value: "alice-old@example.com" };
              return {
                replaced: yield* store.replace(
                  stale,
                  emailIdentifier("user-1", "alice-new@example.com"),
                ),
                notFound: yield* Effect.flip(
                  replaceIdentifier(
                    store,
                    stale,
                    emailIdentifier("user-1", "alice-new@example.com"),
                  ),
                ),
                listed: yield* store.listByUser("user-1"),
              };
            }),
          );
          expect(Option.isNone(result.replaced)).toBe(true);
          expect(result.notFound._tag).toBe("IdentifierNotFoundError");
          expect(result.listed.map((item) => item.value)).toEqual(["alice@example.com"]);
        }),
    );

    it.effect(
      "refuses a replacement for another user, of another type, with the same id, or of the same value",
      () =>
        Effect.gen(function* () {
          const result = yield* runOn(
            Effect.gen(function* () {
              const store = yield* IdentifierStore;
              const alice = yield* store.create(emailIdentifier("user-1", "alice@example.com"));

              return {
                otherUser: yield* Effect.flip(
                  store.replace(alice, emailIdentifier("user-2", "x@example.com")),
                ),
                otherType: yield* Effect.flip(
                  store.replace(
                    alice,
                    makeIdentifier({
                      userId: "user-1",
                      type: "username",
                      value: "alice",
                      now: yield* DateTime.now,
                    }),
                  ),
                ),
                // Reusing `from`'s id would make the claim overwrite `from`, so the
                // release would take the replacement with it.
                sameId: yield* Effect.flip(
                  store.replace(alice, {
                    ...emailIdentifier("user-1", "alice-new@example.com"),
                    id: alice.id,
                  }),
                ),
                sameValue: yield* Effect.flip(
                  store.replace(alice, emailIdentifier("user-1", "alice@example.com", true)),
                ),
                listed: yield* store.listByUser("user-1"),
              };
            }),
          );
          expect(result.otherUser._tag).toBe("AuthError");
          expect(result.otherType._tag).toBe("AuthError");
          expect(result.sameId._tag).toBe("AuthError");
          expect(result.sameValue._tag).toBe("AuthError");
          expect(result.listed.map((item) => [item.value, item.verified])).toEqual([
            ["alice@example.com", false],
          ]);
        }),
    );
  });
});

// ---------------------------------------------------------------------------
// primaryEmail helper
// ---------------------------------------------------------------------------

describe("primaryEmail", () => {
  it("returns null for an empty list", () => {
    expect(Option.isNone(primaryEmail([]))).toBe(true);
  });

  it("returns null when no email identifiers exist", () => {
    const phone = mkIdentifier({ type: "phone", value: "+61400000000", verified: true });
    expect(Option.isNone(primaryEmail([phone]))).toBe(true);
  });

  it("returns null when email exists but is unverified", () => {
    const email = mkIdentifier({ type: "email", verified: false });
    expect(Option.isNone(primaryEmail([email]))).toBe(true);
  });

  it("returns the verified email", () => {
    const email = mkIdentifier({ type: "email", verified: true });
    expect(primaryEmail([email])).toEqual(Option.some(email));
  });

  it("returns the earliest verified email when multiple exist", () => {
    const older = mkIdentifier({
      id: "id-old",
      type: "email",
      value: "old@example.com",
      verified: true,
      createdAt: DateTime.makeUnsafe("2026-01-01T00:00:00.000Z"),
    });
    const newer = mkIdentifier({
      id: "id-new",
      type: "email",
      value: "new@example.com",
      verified: true,
      createdAt: DateTime.makeUnsafe("2026-06-01T00:00:00.000Z"),
    });
    expect(Option.getOrUndefined(primaryEmail([newer, older]))?.id).toBe("id-old");
  });

  it("ignores unverified emails when selecting primary", () => {
    const unverified = mkIdentifier({
      id: "id-unverified",
      type: "email",
      value: "early@example.com",
      verified: false,
      createdAt: DateTime.makeUnsafe("2026-01-01T00:00:00.000Z"),
    });
    const verified = mkIdentifier({
      id: "id-verified",
      type: "email",
      value: "later@example.com",
      verified: true,
      createdAt: DateTime.makeUnsafe("2026-06-01T00:00:00.000Z"),
    });
    expect(Option.getOrUndefined(primaryEmail([unverified, verified]))?.id).toBe("id-verified");
  });
});

// ---------------------------------------------------------------------------
// primaryEmailValue helper
// ---------------------------------------------------------------------------

describe("primaryEmailValue", () => {
  it("returns null for empty list", () => {
    expect(Option.isNone(primaryEmailValue([]))).toBe(true);
  });

  it("returns the email value string for a verified email", () => {
    const email = mkIdentifier({ type: "email", value: "alice@example.com", verified: true });
    expect(primaryEmailValue([email])).toEqual(Option.some("alice@example.com"));
  });
});

// ---------------------------------------------------------------------------
// lookupIdentifier — exact matches only
// ---------------------------------------------------------------------------

/** A user lookup that finds every id. */
const getUser = (id: string) =>
  Effect.succeedSome({ id, createdAt: now, updatedAt: now, attributes: {} });

/** Bob's address, in a store that compares like a `_ai_ci` column. */
const seeded = () => {
  const records = MutableHashMap.empty<string, Identifier>();
  const bob = mkIdentifier({ id: "id-bob", userId: "user-bob", value: "bob@example.com" });
  MutableHashMap.set(records, bob.id, bob);
  return { bob, store: looseCollationIdentifierStore(records) };
};

describe("lookupIdentifier", () => {
  it.effect("passes an exact match through", () =>
    Effect.gen(function* () {
      const { bob, store } = seeded();
      expect(yield* lookupIdentifier(store, "email", "bob@example.com")).toEqual(Option.some(bob));
    }),
  );

  it.effect("treats a record the store matched by case, accent or width as a miss", () =>
    Effect.gen(function* () {
      const { bob, store } = seeded();
      // The store itself answers with Bob's record, as a `_ai_ci` column would.
      expect(yield* store.getByValue("email", "bob@exämple.com")).toEqual(Option.some(bob));
      const lookups = yield* Effect.forEach(
        ["bob@exämple.com", "BOB@example.com", "ｂｏｂ@example.com"],
        (value) => lookupIdentifier(store, "email", value),
        { concurrency: 1 },
      );
      expect(lookups.map(Option.isNone)).toEqual([true, true, true]);
    }),
  );

  it.effect("treats a record of another type as a miss", () =>
    Effect.gen(function* () {
      const store: typeof IdentifierStore.Service = {
        ...memoryIdentifierStore(),
        getByValue: () =>
          Effect.succeed(Option.fromNullishOr(mkIdentifier({ type: "username", value: "bob" }))),
      };
      expect(Option.isNone(yield* lookupIdentifier(store, "email", "bob"))).toBe(true);
    }),
  );

  it.effect("keeps resolveUserByIdentifier and claimIdentifier off the look-alike's owner", () =>
    Effect.gen(function* () {
      const { store } = seeded();

      expect(
        Option.isNone(yield* resolveUserByIdentifier(store, getUser, "email", "bob@exämple.com")),
      ).toBe(true);
      // The look-alike is not reported as Bob's: it is a value of its own.
      const claimed = yield* claimIdentifier(
        store,
        mkIdentifier({ id: "id-eve", userId: "user-eve", value: "bob@exämple.com" }),
      );
      expect(claimed.userId).toBe("user-eve");
    }),
  );

  it.effect("is the only way a core service reads an identifier by value", () =>
    Effect.gen(function* () {
      // Stores implement `getByValue`; everything else goes through
      // `lookupIdentifier`, so a loosely comparing store never redirects a flow.
      const root = import.meta.dirname;
      const sources = (yield* Effect.promise(() => readdir(root, { recursive: true }))).filter(
        (file) => file.endsWith(".ts"),
      );
      const callers = sources.filter(
        (file) =>
          !file.endsWith(".test.ts") &&
          !file.startsWith(`testing${path.sep}`) &&
          !file.startsWith(`sql${path.sep}`) &&
          file !== "Identifier.ts" &&
          file !== "KeyValueStores.ts",
      );
      const texts = yield* Effect.promise(() =>
        Promise.all(callers.map((file) => readFile(path.join(root, file), "utf8"))),
      );
      const offenders = callers.filter((_, index) => /\.getByValue\(/.test(texts[index] ?? ""));
      expect(callers.length).toBeGreaterThan(50);
      expect(offenders).toEqual([]);
    }),
  );
});

/** The `onDangling` error the owner tests expect. */
const dangling = () => "dangling" as const;

describe("findIdentifierOwner", () => {
  it.effect("resolves the exact holder and its owner", () =>
    Effect.gen(function* () {
      const { bob, store } = seeded();
      const found = yield* findIdentifierOwner(
        store,
        getUser,
        "email",
        "bob@example.com",
        dangling,
      );
      expect(Option.getOrUndefined(found)?.identifier).toEqual(bob);
      expect(Option.getOrUndefined(found)?.user?.id).toBe("user-bob");
    }),
  );

  it.effect("is none for an unclaimed value, look-alikes included", () =>
    Effect.gen(function* () {
      const { store } = seeded();
      expect(
        Option.isNone(
          yield* findIdentifierOwner(store, getUser, "email", "bob@exämple.com", dangling),
        ),
      ).toBe(true);
    }),
  );

  it.effect("fails with onDangling when the holder's owner is gone", () =>
    Effect.gen(function* () {
      const { store } = seeded();
      const failure = yield* Effect.flip(
        findIdentifierOwner(store, () => Effect.succeedNone, "email", "bob@example.com", dangling),
      );
      expect(failure).toBe("dangling");
    }),
  );
});
