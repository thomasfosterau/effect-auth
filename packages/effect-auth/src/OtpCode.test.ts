import { sha256Hex } from "./testing/Sha256.ts";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import { verifyCode, type VerifyFailure } from "./OtpCode.ts";
import type { PhoneOtpPurpose, PhoneOtpStore } from "./PhoneOtp.ts";
import { memoryPhoneOtpStore } from "./testing/MemoryStores.ts";

const phoneNumber = "+15550100";
const purpose: PhoneOtpPurpose = "sign-in";
const code = "123456";

/** A store whose reads yield, as a database round trip does. */
const slowReads = (): typeof PhoneOtpStore.Service => {
  const inner = memoryPhoneOtpStore();
  return {
    ...inner,
    get: (number, kind) => Effect.tap(inner.get(number, kind), () => Effect.yieldNow),
  };
};

const verify = (store: typeof PhoneOtpStore.Service, guess: string) =>
  verifyCode(store, {
    address: phoneNumber,
    code: guess,
    purpose,
    maxAttempts: 3,
    matches: (plain, digest) => Effect.succeed(sha256Hex(plain) === digest),
    reject: (_purpose, reason): Effect.Effect<never, VerifyFailure> => Effect.fail(reason),
  }).pipe(Effect.result);

describe("verifyCode under concurrency", () => {
  it.effect(
    "compares at most maxAttempts of a concurrent burst, so a guess past the cap fails even when right",
    () =>
      Effect.gen(function* () {
        const store = slowReads();
        const outcomes = yield* Effect.gen(function* () {
          const now = yield* Clock.currentTimeMillis;
          yield* store.upsert({
            phoneNumber,
            purpose,
            otpHash: sha256Hex(code),
            attempts: 0,
            createdAt: DateTime.makeUnsafe(now),
            expiresAt: DateTime.makeUnsafe(now + 60_000),
          });
          // Nine wrong guesses, then the right one: every guess reads the code
          // before any is counted, as a burst of parallel requests does.
          const guesses = [...Array.makeBy(9, (index) => String(100_000 + index)), code];
          return yield* Effect.forEach(guesses, (guess) => verify(store, guess), {
            concurrency: "unbounded",
          });
        });

        // Three guesses were compared (two mismatches, and the third wrong one
        // exhausted the code); every later one was refused uncompared, the right
        // one among them.
        expect(outcomes.filter(Result.isSuccess)).toHaveLength(0);
        const reasons = outcomes.flatMap((outcome) =>
          Result.isFailure(outcome) ? [outcome.failure] : [],
        );
        expect(reasons.filter((reason) => reason === "mismatch")).toHaveLength(2);
        expect(reasons.filter((reason) => reason !== "mismatch")).toHaveLength(8);
      }),
  );

  it.effect("still accepts the right code within the cap", () =>
    Effect.gen(function* () {
      const store = slowReads();
      const outcome = yield* Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis;
        yield* store.upsert({
          phoneNumber,
          purpose,
          otpHash: sha256Hex(code),
          attempts: 2,
          createdAt: DateTime.makeUnsafe(now),
          expiresAt: DateTime.makeUnsafe(now + 60_000),
        });
        return yield* verify(store, code);
      });
      expect(Result.isSuccess(outcome)).toBe(true);
    }),
  );
});
