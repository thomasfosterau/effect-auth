import { describe, expect, it } from "vite-plus/test";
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
  Effect.runPromise(effect.pipe(Effect.provide(layer)));

describe("secondFactorChallenge", () => {
  it("lets every method through when no gate is provided", async () => {
    expect(await run(secondFactorChallenge(enrolled, "magic-link"))).toEqual(Option.none());
  });

  it("challenges every method by default, and only the users the gate requires it of", async () => {
    const challenged: Array<string> = [];
    const gate = enrolledGate(challenged, [enrolled.id]);
    const answers = await run(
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
  });

  it("exempts only the listed methods", async () => {
    const challenged: Array<string> = [];
    const answers = await run(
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
  });
});

describe("resolveSecondFactorCheck", () => {
  it("keeps a gate it was resolved with when the calling context has none", async () => {
    const challenged: Array<string> = [];
    const check = await run(resolveSecondFactorCheck, enrolledGate(challenged));
    expect(await run(check(enrolled, "magic-link"))).toEqual(Option.some(testChallenge));
    expect(challenged).toEqual([enrolled.id]);
  });

  it("reads a gate from the calling context when it was resolved without one", async () => {
    const challenged: Array<string> = [];
    const check = await run(resolveSecondFactorCheck);
    expect(await run(check(enrolled, "oauth"), enrolledGate(challenged))).toEqual(
      Option.some(testChallenge),
    );
    expect(await run(check(enrolled, "oauth"))).toEqual(Option.none());
  });

  it("exempts a method listed in either context", async () => {
    const challenged: Array<string> = [];
    const check = await run(
      resolveSecondFactorCheck,
      Layer.merge(enrolledGate(challenged), exemptFromSecondFactor("sso")),
    );
    expect(await run(check(enrolled, "sso"))).toEqual(Option.none());
    expect(await run(check(enrolled, "passkey"), exemptFromSecondFactor("passkey"))).toEqual(
      Option.none(),
    );
    expect(await run(check(enrolled, "magic-link"))).toEqual(Option.some(testChallenge));
    expect(challenged).toEqual([enrolled.id]);
  });
});
