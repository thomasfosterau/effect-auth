import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { AuthError } from "./Errors.ts";
import {
  type Identifier,
  IdentifierTakenError,
  makeIdentifier,
  memoryIdentifierStore,
} from "./Identifier.ts";
import { createUserWithIdentifier, type NewUserIdentifier } from "./UserStore.ts";
import type { User } from "./Types.ts";

const now = DateTime.makeUnsafe("2026-10-15T00:00:00.000Z");

const makeUser = (id: string): User => ({ id, createdAt: now, updatedAt: now, attributes: {} });

const email: NewUserIdentifier = { type: "email", value: "ada@example.com", verified: false };

/**
 * A user writer that keeps the address on the user row, as a single-table
 * store does: the identifier it was given is held from the insert on, with the
 * user's id as its id. A unique index on the address rejects a held one.
 */
const rowWriter = (
  records: MutableHashMap.MutableHashMap<string, Identifier>,
  id: string,
  written?: Partial<Identifier>,
) => {
  const inputs: Array<NewUserIdentifier> = [];
  const create = (identifier: NewUserIdentifier) =>
    Effect.suspend(() => {
      inputs.push(identifier);
      const taken = Array.findFirst(
        MutableHashMap.values(records),
        (held) => held.type === identifier.type && held.value === identifier.value,
      );
      if (Option.isSome(taken)) {
        return Effect.fail(new AuthError({ message: "unique index on users.email" }));
      }
      MutableHashMap.set(records, id, {
        id,
        userId: id,
        type: identifier.type,
        value: identifier.value,
        verified: identifier.verified,
        ...(identifier.verifiedAt !== undefined && { verifiedAt: identifier.verifiedAt }),
        createdAt: now,
        ...written,
      });
      return Effect.succeed({ user: makeUser(id), created: true });
    });
  return { create, inputs };
};

/**
 * A user writer that finds or creates on the address: when a user already
 * holds it, it returns that user and reports `created: false`.
 */
const findOrCreateWriter = (
  records: MutableHashMap.MutableHashMap<string, Identifier>,
  id: string,
) => {
  const create = (identifier: NewUserIdentifier) =>
    Effect.sync(() => {
      const held = Array.findFirst(
        MutableHashMap.values(records),
        (record) => record.type === identifier.type && record.value === identifier.value,
      );
      return Option.isSome(held)
        ? { user: makeUser(held.value.userId), created: false }
        : { user: makeUser(id), created: true };
    });
  return { create };
};

/** A user writer that keeps identifiers elsewhere, and so ignores the field. */
const tableWriter = (id: string) => {
  const inputs: Array<NewUserIdentifier> = [];
  const create = (identifier: NewUserIdentifier) =>
    Effect.sync(() => {
      inputs.push(identifier);
      return { user: makeUser(id), created: true };
    });
  return { create, inputs };
};

const create = () => Effect.succeed({ user: makeUser("existing"), created: false });

describe("createUserWithIdentifier", () => {
  it.effect(
    "passes the identifier to create, and claims it in a store that keeps identifiers apart",
    () =>
      Effect.gen(function* () {
        const records = MutableHashMap.empty<string, Identifier>();
        const writer = tableWriter("u-1");

        const result = yield* createUserWithIdentifier(
          memoryIdentifierStore(records),
          email,
          writer.create,
        );

        expect(writer.inputs).toEqual([email]);
        expect(result.user.id).toBe("u-1");
        expect(result.identifier).toMatchObject({
          userId: "u-1",
          type: "email",
          value: "ada@example.com",
          verified: false,
        });
        expect(Array.fromIterable(MutableHashMap.values(records))).toEqual([result.identifier]);
      }),
  );

  it.effect("finds the address already held when the store wrote it into the user row", () =>
    Effect.gen(function* () {
      const records = MutableHashMap.empty<string, Identifier>();
      const writer = rowWriter(records, "u-1");

      const result = yield* createUserWithIdentifier(
        memoryIdentifierStore(records),
        email,
        writer.create,
      );

      expect(writer.inputs).toEqual([email]);
      // The row's record, not a second claim: one identifier, keyed by the user.
      expect(result.identifier).toEqual(Option.getOrUndefined(MutableHashMap.get(records, "u-1")));
      expect(MutableHashMap.size(records)).toBe(1);
    }),
  );

  it.effect("marks the held address verified when the flow asked for a verified one", () =>
    Effect.gen(function* () {
      const records = MutableHashMap.empty<string, Identifier>();
      const verifiedAt = DateTime.makeUnsafe("2026-10-15T01:00:00.000Z");
      // A writer that stores the address but not its verification.
      const writer = rowWriter(records, "u-1", { verified: false });

      const result = yield* createUserWithIdentifier(
        memoryIdentifierStore(records),
        { ...email, verified: true, verifiedAt },
        writer.create,
      );

      expect(result.identifier).toMatchObject({ id: "u-1", verified: true, verifiedAt });
      expect(Option.getOrUndefined(MutableHashMap.get(records, "u-1"))).toMatchObject({
        verified: true,
        verifiedAt,
      });
    }),
  );

  it.effect(
    "fails with IdentifierTakenError when another user holds the address before the claim",
    () =>
      Effect.gen(function* () {
        const records = MutableHashMap.empty<string, Identifier>();
        const other = makeIdentifier({
          userId: "u-0",
          type: "email",
          value: email.value,
          now: yield* DateTime.now,
        });
        MutableHashMap.set(records, other.id, other);
        const writer = tableWriter("u-1");

        const error = yield* Effect.flip(
          createUserWithIdentifier(memoryIdentifierStore(records), email, writer.create),
        );

        expect(error).toBeInstanceOf(IdentifierTakenError);
        expect(Array.fromIterable(MutableHashMap.values(records))).toEqual([other]);
      }),
  );

  it.effect("fails with IdentifierTakenError when the row's unique index rejects the insert", () =>
    Effect.gen(function* () {
      const records = MutableHashMap.empty<string, Identifier>();
      const other = makeIdentifier({
        userId: "u-0",
        type: "email",
        value: email.value,
        now: yield* DateTime.now,
      });
      MutableHashMap.set(records, other.id, other);
      const writer = rowWriter(records, "u-1");

      const error = yield* Effect.flip(
        createUserWithIdentifier(memoryIdentifierStore(records), email, writer.create),
      );

      expect(error).toBeInstanceOf(IdentifierTakenError);
      expect(writer.inputs).toEqual([email]);
      expect(MutableHashMap.has(records, "u-1")).toBe(false);
    }),
  );

  it.effect(
    "fails with IdentifierTakenError when create returns the existing owner, and changes nothing",
    () =>
      Effect.gen(function* () {
        const records = MutableHashMap.empty<string, Identifier>();
        // The victim holds the address, unverified, from the insert on.
        const victim = rowWriter(records, "victim");
        yield* createUserWithIdentifier(memoryIdentifierStore(records), email, victim.create);
        const before = structuredClone(Array.fromIterable(MutableHashMap.values(records)));
        const writer = findOrCreateWriter(records, "u-1");

        const error = yield* Effect.flip(
          createUserWithIdentifier(
            memoryIdentifierStore(records),
            { ...email, verified: true, verifiedAt: now },
            writer.create,
          ),
        );

        expect(error).toBeInstanceOf(IdentifierTakenError);
        // The victim's address is neither re-claimed nor marked verified.
        expect(Array.fromIterable(MutableHashMap.values(records))).toEqual(before);
        expect(Option.getOrUndefined(MutableHashMap.get(records, "victim"))).toMatchObject({
          userId: "victim",
          verified: false,
        });
      }),
  );

  it.effect(
    "fails with IdentifierTakenError when create reports an existing user that holds no address",
    () =>
      Effect.gen(function* () {
        const records = MutableHashMap.empty<string, Identifier>();

        const error = yield* Effect.flip(
          createUserWithIdentifier(memoryIdentifierStore(records), email, create),
        );

        expect(error).toBeInstanceOf(IdentifierTakenError);
        expect(MutableHashMap.size(records)).toBe(0);
      }),
  );

  it.effect("keeps create's failure when the lookup after it fails too", () =>
    Effect.gen(function* () {
      const records = MutableHashMap.empty<string, Identifier>();
      const failure = new AuthError({ message: "insert into users failed" });
      const store = {
        ...memoryIdentifierStore(records),
        getByValue: () => Effect.fail(new AuthError({ message: "lookup failed" })),
      };

      const error = yield* Effect.flip(
        createUserWithIdentifier(store, email, () => Effect.fail(failure)),
      );

      expect(error).toBe(failure);
    }),
  );

  it.effect("passes any other failure of create through", () =>
    Effect.gen(function* () {
      const records = MutableHashMap.empty<string, Identifier>();
      const failure = new AuthError({ message: "database unavailable" });

      const error = yield* Effect.flip(
        createUserWithIdentifier(memoryIdentifierStore(records), email, () => Effect.fail(failure)),
      );

      expect(error).toBe(failure);
    }),
  );
});
