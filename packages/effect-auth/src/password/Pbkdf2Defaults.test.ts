import { describe, expect, vi, beforeEach, assert } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { PasswordHasher, pbkdf2Hasher } from "./Password.ts";

// Pins PBKDF2's production default (600,000 iterations) and the `iterations`
// option without running a 600,000-iteration derivation: the platform `Kdf`'s
// `derive` is replaced by a stub that records the algorithm it was asked for
// and returns a zero key at once. The round trips at a cheap explicit count are
// in `Password.test.ts`, which runs the real KDF.
const derive = vi.spyOn(PlatformCrypto.kdf(), "derive");

/** The iteration count of every derivation the stub saw, in order. */
const counts = (): Array<Option.Option<number>> =>
  derive.mock.calls.map(([algorithm]) =>
    "iterations" in algorithm ? Option.some(algorithm.iterations) : Option.none(),
  );

beforeEach(() => {
  derive.mockReset();
  derive.mockImplementation((_algorithm, _secret, { length }) =>
    Effect.succeed(new Uint8Array(length)),
  );
});

const SALT = "00".repeat(16);
const KEY = "00".repeat(32);

describe("pbkdf2 defaults", () => {
  it.effect("pbkdf2Hasher() derives and encodes 600,000 iterations", () =>
    Effect.gen(function* () {
      const { hash } = yield* pbkdf2Hasher().hash("default-params");
      expect(hash).toMatch(/^pbkdf2-sha256\$600000\$[0-9a-f]{32}\$[0-9a-f]{64}$/);
      expect(derive).toHaveBeenCalledOnce();
      expect(counts()[0]).toEqual(Option.some(600000));
    }),
  );

  it.effect("PasswordHasher.layer() uses the same default", () =>
    Effect.gen(function* () {
      const { hash } = yield* Effect.provide(
        Effect.gen(function* () {
          const hasher = yield* PasswordHasher;
          return yield* hasher.hash("default-params");
        }),
        PasswordHasher.layer(),
      );
      expect(hash.startsWith("pbkdf2-sha256$600000$")).toBe(true);
      expect(counts()[0]).toEqual(Option.some(600000));
    }),
  );

  it.effect("needsRehash flags any hash below the default count", () =>
    Effect.gen(function* () {
      const hasher = pbkdf2Hasher();
      assert(hasher.needsRehash !== undefined, "the hasher reports rehashing");
      const nr = hasher.needsRehash;
      expect(yield* nr(`pbkdf2-sha256$600000$${SALT}$${KEY}`)).toBe(false);
      expect(yield* nr(`pbkdf2-sha256$599999$${SALT}$${KEY}`)).toBe(true);
    }),
  );

  it.effect("needsRehash flags a stored key that is not 32 bytes, even at the current count", () =>
    Effect.gen(function* () {
      const hasher = pbkdf2Hasher();
      expect(
        yield* hasher.needsRehash === undefined
          ? Effect.succeed(false)
          : hasher.needsRehash(`pbkdf2-sha256$600000$${SALT}$${"00".repeat(64)}`),
      ).toBe(true);
    }),
  );
});

describe("pbkdf2 iterations option", () => {
  it.effect("encodes the configured count and passes it to the KDF", () =>
    Effect.gen(function* () {
      const { hash } = yield* pbkdf2Hasher({ iterations: 1000 }).hash("pw");
      expect(hash.startsWith("pbkdf2-sha256$1000$")).toBe(true);
      expect(counts()[0]).toEqual(Option.some(1000));
    }),
  );

  it.effect("PasswordHasher.layer({ iterations }) forwards the option", () =>
    Effect.gen(function* () {
      const { hash } = yield* Effect.provide(
        Effect.gen(function* () {
          const hasher = yield* PasswordHasher;
          return yield* hasher.hash("pw");
        }),
        PasswordHasher.layer({ iterations: 1000 }),
      );
      expect(hash.startsWith("pbkdf2-sha256$1000$")).toBe(true);
      expect(counts()[0]).toEqual(Option.some(1000));
    }),
  );

  it("accepts 1 and Node's largest count, 2^31 - 1", async () => {
    await Array.reduce([1, 2 ** 31 - 1], Promise.resolve(), async (previous, iterations) => {
      await previous;
      derive.mockClear();
      const { hash } = await Effect.runPromise(pbkdf2Hasher({ iterations }).hash("pw"));
      expect(hash.startsWith(`pbkdf2-sha256$${iterations}$`)).toBe(true);
      expect(counts()[0]).toEqual(Option.some(iterations));
    });
  });

  it.effect("needsRehash compares against the configured count, not the default", () =>
    Effect.gen(function* () {
      const hasher = pbkdf2Hasher({ iterations: 1000 });
      assert(hasher.needsRehash !== undefined, "the hasher reports rehashing");
      const nr = hasher.needsRehash;
      expect(yield* nr(`pbkdf2-sha256$1000$${SALT}$${KEY}`)).toBe(false);
      expect(yield* nr(`pbkdf2-sha256$999$${SALT}$${KEY}`)).toBe(true);
      // A stronger stored hash is kept, even above the configured count.
      expect(yield* nr(`pbkdf2-sha256$600000$${SALT}$${KEY}`)).toBe(false);
    }),
  );

  it.effect("verify reads the count from the stored hash, not the configured one", () =>
    Effect.gen(function* () {
      const stored = `pbkdf2-sha256$5000$${SALT}$${KEY}`;
      const hasher = pbkdf2Hasher({ iterations: 1000 });
      expect(yield* hasher.verify("pw", stored)).toBe(true);
      expect(counts()[0]).toEqual(Option.some(5000));
    }),
  );

  it.each([
    ["0", 0],
    ["a negative count", -1],
    ["a fraction", 1.5],
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["2^31, one past Node's limit", 2 ** 31],
    ["3e9, a safe integer above Node's limit", 3e9],
  ])(
    "hash refuses iterations = %s as a HashingError, before any KDF call",
    async (_label, iterations) => {
      // Node rejects these only when it derives a key, so an unchecked hasher
      // would write a hash that verify cannot read.
      const result = await Effect.runPromise(
        Effect.result(pbkdf2Hasher({ iterations }).hash("pw")),
      );
      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("HashingError");
      expect(derive).not.toHaveBeenCalled();
    },
  );
});

// A stored hash with the given count. The key is a placeholder: the stub
// derives a zero key, so an all-zero stored key verifies at any count that
// is allowed to run.
const stored = (count: string) => `pbkdf2-sha256$${count}$${SALT}$${KEY}`;

describe("pbkdf2 stored iteration limit", () => {
  it.each([
    ["one past the 5,000,000 cap", "5000001"],
    ["Node's largest count, 2^31 - 1", String(2 ** 31 - 1)],
    ["a safe integer above Node's limit", "3000000000"],
  ])(
    "refuses a stored hash with %s as a HashingError before running the KDF",
    async (_label, count) => {
      const hash = stored(count);
      const result = await Effect.runPromise(Effect.result(pbkdf2Hasher().verify("pw", hash)));
      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("HashingError");
      // Refused before any derivation: an unguarded verify would run PBKDF2 at
      // this count, minutes of CPU at the top of the range.
      expect(derive).not.toHaveBeenCalled();
      expect(
        await Effect.runPromise(
          (pbkdf2Hasher().needsRehash ?? (() => Effect.succeed(false)))(hash),
        ),
      ).toBe(true);
    },
  );

  it.effect("verifies a stored count at the 5,000,000 cap", () =>
    Effect.gen(function* () {
      expect(yield* pbkdf2Hasher().verify("pw", stored("5000000"))).toBe(true);
      expect(counts()[0]).toEqual(Option.some(5000000));
    }),
  );

  it.effect("a configured count above the cap still verifies its own hashes", () =>
    Effect.gen(function* () {
      // The cap follows the configured count, so the hasher's own hashes verify,
      // as scrypt's cap follows its configured cost.
      const hasher = pbkdf2Hasher({ iterations: 6000000 });
      const hashed = yield* hasher.hash("pw");
      expect(hashed.hash.startsWith("pbkdf2-sha256$6000000$")).toBe(true);
      expect(yield* hasher.verify("pw", hashed.hash)).toBe(true);
      expect(counts()[1]).toEqual(Option.some(6000000));
      // A hasher with the default cap still refuses that stored count.
      const defaultCap = yield* Effect.result(pbkdf2Hasher().verify("pw", hashed.hash));
      expect(defaultCap._tag).toBe("Failure");
      expect(derive).toHaveBeenCalledTimes(2);
    }),
  );

  it.each([
    ["NaN", Number.NaN],
    ["Infinity", Number.POSITIVE_INFINITY],
    ["a fraction", 1.5],
    ["a safe integer above Node's limit", 3e9],
    ["2^31, one past Node's limit", 2 ** 31],
  ])(
    "a non-finite or unusable configured count (%s) does not lift the cap",
    async (_label, iterations) => {
      // The cap is max(5,000,000, the configured count) only for a usable
      // configured count; for any other value it stays at 5,000,000.
      const hasher = pbkdf2Hasher({ iterations });
      await Array.reduce(
        ["5000001", String(2 ** 31 - 1), "3000000000"],
        Promise.resolve(),
        async (previous, count) => {
          await previous;
          const result = await Effect.runPromise(Effect.result(hasher.verify("pw", stored(count))));
          expect(result._tag).toBe("Failure");
          assert(Result.isFailure(result));
          expect(result.failure._tag).toBe("HashingError");
        },
      );
      expect(derive).not.toHaveBeenCalled();
    },
  );
});

const withLengths = (saltBytes: number, keyBytes: number) =>
  `pbkdf2-sha256$1000$${"00".repeat(saltBytes)}$${"00".repeat(keyBytes)}`;

describe("pbkdf2 stored salt and digest lengths", () => {
  it.each([
    ["a 1-byte digest, which random passwords match", 1, 16],
    ["a 15-byte digest", 15, 16],
    ["a 65-byte digest, a third pass of the KDF", 65, 16],
    ["a 640-byte digest, 20 passes of the KDF", 640, 16],
    ["a 7-byte salt", 32, 7],
    ["a 65-byte salt", 32, 65],
  ])("refuses %s as a HashingError before running the KDF", async (_label, keyBytes, saltBytes) => {
    const hash = withLengths(saltBytes, keyBytes);
    const result = await Effect.runPromise(Effect.result(pbkdf2Hasher().verify("pw", hash)));
    assert(Result.isFailure(result));
    expect(result.failure._tag).toBe("HashingError");
    expect(derive).not.toHaveBeenCalled();
    expect(
      await Effect.runPromise((pbkdf2Hasher().needsRehash ?? (() => Effect.succeed(false)))(hash)),
    ).toBe(true);
  });

  it.effect("refuses a stored hash longer than 512 characters before parsing it", () =>
    Effect.gen(function* () {
      const hash = `pbkdf2-sha256$1000$${SALT}$${KEY}${"0".repeat(512)}`;
      const result = yield* Effect.result(pbkdf2Hasher().verify("pw", hash));
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("HashingError");
      expect(derive).not.toHaveBeenCalled();
      expect(yield* (pbkdf2Hasher().needsRehash ?? (() => Effect.succeed(false)))(hash)).toBe(true);
    }),
  );

  it.each([
    [16, 8],
    [64, 64],
  ])("verifies a %i-byte digest with a %i-byte salt", async (keyBytes, saltBytes) => {
    const hash = withLengths(saltBytes, keyBytes);
    expect(await Effect.runPromise(pbkdf2Hasher().verify("pw", hash))).toBe(true);
    expect(derive.mock.calls[0]?.[2].length).toBe(keyBytes);
  });

  it.effect("a substituted KDF that answers an empty key verifies nothing", () =>
    Effect.gen(function* () {
      derive.mockImplementation(() => Effect.succeed(new Uint8Array(0)));
      expect(yield* pbkdf2Hasher().verify("pw", stored("1000"))).toBe(false);
    }),
  );
});
