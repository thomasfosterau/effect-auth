import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Schema from "effect/Schema";
import { describe, expect } from "vite-plus/test";
import * as Portable from "./Portable.ts";

/** An int8 cell as one driver or another returns it. */
type Cell = number | bigint | string;

const each = <A, B, E>(inputs: ReadonlyArray<A>, transform: (a: A) => Effect.Effect<B, E>) =>
  Effect.forEach(inputs, (input) => transform(input), { concurrency: 1 });

// Unit level: an int8 cell decodes the same in each shape a driver returns.
describe("Portable instants", () => {
  const instant: Schema.Codec<DateTime.Utc, Cell> = Portable.tables.sessions.expiresAt.codec;
  const decode = Schema.decodeUnknownEffect(instant);
  const millis = 1_765_000_000_123;

  it.effect("read the same from a number, a bigint and a decimal string", () =>
    Effect.gen(function* () {
      const decoded = yield* each([millis, BigInt(millis), String(millis)], decode);
      expect(decoded.map(DateTime.toEpochMillis)).toEqual([millis, millis, millis]);
    }),
  );

  it.effect("refuse a value past the safe integer range rather than round it", () =>
    Effect.gen(function* () {
      const exits = yield* each(["9007199254740993", 9_007_199_254_740_993n], (cell) =>
        Effect.exit(decode(cell)),
      );
      expect(exits.every(Exit.isFailure)).toBe(true);
    }),
  );

  it.effect("encode as epoch milliseconds", () =>
    Effect.gen(function* () {
      const encoded = yield* Schema.encodeEffect(instant)(DateTime.makeUnsafe(millis));
      expect(encoded).toBe(millis);
    }),
  );
});

describe("Portable booleans", () => {
  const codec: Schema.Codec<boolean, Cell> = Portable.tables.identifiers.verified.codec;
  const encode = Schema.encodeEffect(codec);
  const decode = Schema.decodeUnknownEffect(codec);

  it.effect("are stored as 0 and 1", () =>
    Effect.gen(function* () {
      expect(yield* each([true, false], encode)).toEqual([1, 0]);
      expect(yield* each([1, 0, 1n, "0"], decode)).toEqual([true, false, true, false]);
    }),
  );
});
