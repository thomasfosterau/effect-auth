import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import { enrolledGate, testChallenge } from "../testing/SecondFactor.ts";
import type { User } from "../Types.ts";
import {
  exemptFromSecondFactor,
  resolveSecondFactorCheck,
  secondFactorChallenge,
} from "./EmailPassword.ts";

const now = DateTime.nowUnsafe();
const enrolled: User = { id: "enrolled", createdAt: now, updatedAt: now, attributes: {} };
const other: User = { id: "other", createdAt: now, updatedAt: now, attributes: {} };

const run = <A, E>(effect: Effect.Effect<A, E>, layer: Layer.Layer<never> = Layer.empty) =>
  effect.pipe(Effect.provide(layer));

describe("secondFactorChallenge", () => {
  it.effect("lets every method through when no gate is provided", () =>
    Effect.gen(function* () {
      expect(yield* run(secondFactorChallenge(enrolled, "magic-link"))).toEqual(Option.none());
    }),
  );

  it.effect("challenges every method by default, and only the users the gate requires it of", () =>
    Effect.gen(function* () {
      const challenged: Array<string> = [];
      const gate = enrolledGate(challenged, [enrolled.id]);
      const answers = yield* run(
        Effect.all(
          [
            secondFactorChallenge(enrolled, "email-password"),
            secondFactorChallenge(enrolled, "magic-link"),
            secondFactorChallenge(enrolled, "sso"),
            secondFactorChallenge(other, "magic-link"),
          ],
          { concurrency: 1 },
        ).pipe(Effect.provide(gate)),
      );
      expect(answers).toEqual([
        Option.some(testChallenge),
        Option.some(testChallenge),
        Option.some(testChallenge),
        Option.none(),
      ]);
      expect(challenged).toEqual([enrolled.id, enrolled.id, enrolled.id]);
    }),
  );

  it.effect("exempts only the listed methods", () =>
    Effect.gen(function* () {
      const challenged: Array<string> = [];
      const answers = yield* run(
        Effect.all(
          [
            secondFactorChallenge(enrolled, "sso"),
            secondFactorChallenge(enrolled, "passkey"),
            secondFactorChallenge(enrolled, "oauth"),
          ],
          { concurrency: 1 },
        ).pipe(Effect.provide(enrolledGate(challenged))),
        exemptFromSecondFactor("sso", "passkey"),
      );
      expect(answers).toEqual([Option.none(), Option.none(), Option.some(testChallenge)]);
      expect(challenged).toEqual([enrolled.id]);
    }),
  );
});

describe("resolveSecondFactorCheck", () => {
  it.effect("keeps a gate it was resolved with when the calling context has none", () =>
    Effect.gen(function* () {
      const challenged: Array<string> = [];
      const check = yield* run(resolveSecondFactorCheck, enrolledGate(challenged));
      expect(yield* run(check(enrolled, "magic-link"))).toEqual(Option.some(testChallenge));
      expect(challenged).toEqual([enrolled.id]);
    }),
  );

  it.effect("reads a gate from the calling context when it was resolved without one", () =>
    Effect.gen(function* () {
      const challenged: Array<string> = [];
      const check = yield* run(resolveSecondFactorCheck);
      expect(yield* run(check(enrolled, "oauth"), enrolledGate(challenged))).toEqual(
        Option.some(testChallenge),
      );
      expect(yield* run(check(enrolled, "oauth"))).toEqual(Option.none());
    }),
  );

  it.effect("exempts a method listed in either context", () =>
    Effect.gen(function* () {
      const challenged: Array<string> = [];
      const check = yield* run(
        resolveSecondFactorCheck,
        Layer.merge(enrolledGate(challenged), exemptFromSecondFactor("sso")),
      );
      expect(yield* run(check(enrolled, "sso"))).toEqual(Option.none());
      expect(yield* run(check(enrolled, "passkey"), exemptFromSecondFactor("passkey"))).toEqual(
        Option.none(),
      );
      expect(yield* run(check(enrolled, "magic-link"))).toEqual(Option.some(testChallenge));
      expect(challenged).toEqual([enrolled.id]);
    }),
  );
});
