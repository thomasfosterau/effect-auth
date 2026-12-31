/**
 * Test helpers shared by the passwordless suites (`MagicLink.test.ts`,
 * `PhoneOtp.test.ts`, `email/EmailOtp.test.ts`).
 *
 * Never published (`tsconfig.json` excludes this file; the rest of `src/testing/`
 * is the public `./testing` subpath).
 */
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import type * as MutableHashMap from "effect/MutableHashMap";
import type * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Predicate from "effect/Predicate";
import { SecureRandom } from "effect/crypto";
import { vi } from "vite-plus/test";
import type * as Types from "../Types.ts";
import { memoryOtpFailures } from "./MemoryStores.ts";

/** A `send` outcome as a caller sees it, apart from the time-dependent `retryAfter`. */
export const observable = (
  result:
    | { readonly _tag: "Success" }
    | {
        readonly _tag: "Failure";
        readonly failure: { readonly _tag: string; readonly message: string };
      },
) =>
  Predicate.isTagged(result, "Failure")
    ? { _tag: "Failure", error: result.failure._tag, message: result.failure.message }
    : { _tag: "Success" };

/**
 * A deterministic `SecureRandom` whose every random byte is 0. Every random
 * integer it derives is the range's lower bound, so the only OTP it can
 * produce is all zeros.
 */
export const zeroCrypto: typeof SecureRandom.SecureRandom.Service = SecureRandom.make(
  (size) => new Uint8Array(size),
);

/**
 * {@link memoryOtpFailures} over `failures`, logging each call's name to
 * `ops` as the suites' recording code stores log theirs.
 */
export const recordingOtpFailures = <P extends string>(
  failures: MutableHashMap.MutableHashMap<string, Types.OtpFailures>,
  ops: Array<string>,
): ReturnType<typeof memoryOtpFailures<P>> => {
  const inner = memoryOtpFailures<P>(failures);
  const log = (op: string) => Effect.sync(() => void ops.push(op));
  return {
    getFailures: (address, purpose) =>
      Effect.andThen(log("getFailures"), inner.getFailures(address, purpose)),
    recordFailure: (address, purpose, at) =>
      Effect.andThen(log("recordFailure"), inner.recordFailure(address, purpose, at)),
    clearFailures: (address, purpose) =>
      Effect.andThen(log("clearFailures"), inner.clearFailures(address, purpose)),
  };
};

/** A code no OTP matches: OTPs are digits only. */
export const wrongCode = "not-a-code";

/**
 * The verify sequences the enumeration tests compare across addresses: wrong codes
 * up to and past the attempt limit, and a code tried after expiry.
 */
export const verifySequences = ["wrong codes", "expired code"] as const;
export type VerifySequence = (typeof verifySequences)[number];

/** A stored OTP record as the enumeration comparison sees it. */
export interface RecordState {
  readonly attempts: number;
  /** `expiresAt - createdAt`. */
  readonly lifetime: number;
}

/**
 * Run one verify sequence for one address and return, for each step, what the
 * caller observes and the address's stored record. The suite must fake `Date`
 * (`vi.useFakeTimers({ toFake: ["Date"] })`): the expiry step moves it past
 * `expiresIn`.
 */
export const runVerifySequence = <
  E extends { readonly _tag: string; readonly message: string },
  SendError = never,
>(
  sequence: VerifySequence,
  options: {
    readonly maxAttempts: number;
    readonly expiresIn: number;
    /** Request a code for the address; left out, no code is requested. */
    readonly send?: Effect.Effect<void, SendError>;
    /** Try {@link wrongCode} for the address. */
    readonly verify: Effect.Effect<unknown, E>;
    /** The address's stored record, or `None`. */
    readonly record: () => Option.Option<RecordState>;
  },
) =>
  Effect.gen(function* () {
    if (options.send !== undefined) {
      yield* Effect.orDie(options.send);
    }
    const record = Effect.sync(options.record);
    const sent = {
      answer: "sent",
      record: yield* record,
    };
    if (sequence === "expired code") {
      yield* Effect.sync(() =>
        vi.setSystemTime(DateTime.toEpochMillis(DateTime.nowUnsafe()) + options.expiresIn + 1),
      );
    }
    const tries = sequence === "wrong codes" ? options.maxAttempts + 1 : 2;
    const attempts = yield* Effect.forEach(
      Array.makeBy(tries, () => options.verify),
      (verify) =>
        Effect.gen(function* () {
          const result = yield* Effect.result(verify);

          return { answer: observable(result), record: yield* record };
        }),
      { concurrency: 1 },
    );

    return [sent, ...attempts];
  });

/** Run `send` twice in a row, keeping both outcomes. */
export const sendTwice = <E>(send: Effect.Effect<void, E>) =>
  Effect.all([Effect.result(send), Effect.result(send)], { concurrency: 1 });

/** The (faked) current time, in epoch ms. */
const nowMillis = (): number => DateTime.toEpochMillis(DateTime.nowUnsafe());

/** Move the faked `Date` forward by `ms`. */
export const advanceTime = (ms: number): Effect.Effect<void> =>
  Effect.sync(() => vi.setSystemTime(nowMillis() + ms));
