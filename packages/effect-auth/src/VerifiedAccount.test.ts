import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Result from "effect/Result";
import { assert, describe, expect, it } from "vite-plus/test";
import {
  IdentifierStore,
  type IdentifierType,
  makeIdentifier,
  memoryIdentifierStore,
} from "./Identifier.ts";
import { verifiedAccountGate } from "./VerifiedAccount.ts";
import { expectFailTagResult } from "./testing/ResultAssertions.ts";

/** The gate's answer for an account holding `held`. */
const gateFor = (held: ReadonlyArray<{ type: IdentifierType; verified: boolean }>) => {
  const identifiers = memoryIdentifierStore();
  return Effect.runSync(
    Effect.gen(function* () {
      yield* Effect.forEach(
        held,
        ({ type, verified }, index) =>
          identifiers.create(
            makeIdentifier({
              userId: "u",
              type,
              value: `${type}-${index}`,
              verified,
              now: DateTime.makeUnsafe(0),
            }),
          ),
        { concurrency: 1, discard: true },
      );
      const gate = yield* verifiedAccountGate.pipe(
        Effect.provideService(IdentifierStore, identifiers),
      );
      return yield* Effect.result(gate("u"));
    }),
  );
};

describe("verifiedAccountGate: a credential is enrolled only on an account holding a verified identifier", () => {
  it("refuses an account whose only address is unverified", () => {
    const result = gateFor([{ type: "email", verified: false }]);
    assert(Result.isFailure(result));
    expect(result.failure._tag).toBe("UnverifiedAccountError");
    expect(result.failure.code).toBe("ACCOUNT_NOT_VERIFIED");
  });

  it("refuses an account with no identifier at all", () => {
    expectFailTagResult(gateFor([]), "UnverifiedAccountError");
  });

  it.each([
    ["a verified email", "email"],
    ["a verified phone", "phone"],
  ] as const)("lets through an account holding %s", (_, type) => {
    expect(
      Result.isSuccess(
        gateFor([
          { type: "email", verified: false },
          { type, verified: true },
        ]),
      ),
    ).toBe(true);
  });

  it("lets every account through when the app has no IdentifierStore", () => {
    const gate = Effect.runSync(verifiedAccountGate);
    expect(Result.isSuccess(Effect.runSync(Effect.result(gate("u"))))).toBe(true);
  });
});
