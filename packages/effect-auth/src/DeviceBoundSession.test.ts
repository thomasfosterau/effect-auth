import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as DeviceBoundSession from "./DeviceBoundSession.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { RootSecret, type RootSecretError } from "./RootSecret.ts";
import { dbscKey, dbscProof } from "./testing/TestDbsc.ts";

const OLD_SECRET = "an earlier root secret of at least 32 bytes";
const NEW_SECRET = "the current root secret of at least 32 bytes!";

const run = <A>(
  effect: Effect.Effect<A, never, RootSecret | PlatformCrypto.Services>,
  secret: Layer.Layer<RootSecret, RootSecretError> = RootSecret.layer(NEW_SECRET),
) => effect.pipe(Effect.provide(Layer.merge(secret, PlatformCrypto.layer)));

const NOW = 1_700_000_000_000;

describe("DeviceBoundSession", () => {
  it.effect("accepts a bound cookie for its session until it expires", () =>
    Effect.gen(function* () {
      const value = yield* run(DeviceBoundSession.boundCookieValue("session-a", NOW + 1_000));
      expect(yield* run(DeviceBoundSession.verifyBoundCookie(value, NOW))).toEqual(
        Option.some("session-a"),
      );
      expect(yield* run(DeviceBoundSession.verifyBoundCookie(value, NOW + 1_000))).toEqual(
        Option.none(),
      );
    }),
  );

  it.effect("refuses a bound cookie renamed to another session or given a later expiry", () =>
    Effect.gen(function* () {
      const value = yield* run(DeviceBoundSession.boundCookieValue("session-a", NOW + 1_000));
      const [, expiresAt, mac] = value.split(".");
      const verdicts = yield* Effect.promise(() =>
        Promise.all(
          [`session-b.${expiresAt}.${mac}`, `session-a.${NOW + 9_000}.${mac}`].map((forged) =>
            Effect.runPromise(run(DeviceBoundSession.verifyBoundCookie(forged, NOW))),
          ),
        ),
      );
      expect(verdicts).toEqual([Option.none(), Option.none()]);
    }),
  );

  it.effect("accepts a challenge for its session only, and only for five minutes", () =>
    Effect.gen(function* () {
      const challenge = yield* run(DeviceBoundSession.challenge("session-a", NOW));
      const at = (now: number, sessionId = "session-a") =>
        run(DeviceBoundSession.verifyChallenge(challenge, sessionId, now));
      expect(yield* at(NOW + DeviceBoundSession.CHALLENGE_TTL_MS)).toEqual(Option.some(NOW));
      expect(yield* at(NOW + DeviceBoundSession.CHALLENGE_TTL_MS + 1)).toEqual(Option.none());
      expect(yield* at(NOW - 1)).toEqual(Option.none());
      expect(yield* at(NOW, "session-b")).toEqual(Option.none());
    }),
  );

  it.effect("still accepts what the previous root secret signed", () =>
    Effect.gen(function* () {
      const value = yield* run(
        DeviceBoundSession.boundCookieValue("session-a", NOW + 1_000),
        RootSecret.layer(OLD_SECRET),
      );
      const rotated = RootSecret.layer(NEW_SECRET, { previous: [OLD_SECRET] });
      expect(yield* run(DeviceBoundSession.verifyBoundCookie(value, NOW), rotated)).toEqual(
        Option.some("session-a"),
      );
      expect(yield* run(DeviceBoundSession.verifyBoundCookie(value, NOW))).toEqual(Option.none());
    }),
  );

  it.effect("checks a refresh proof against the stored key, not one the proof names", () =>
    Effect.gen(function* () {
      const stored = dbscKey();
      const attacker = dbscKey();
      const proof = (signer: ReturnType<typeof dbscKey>) =>
        Effect.flatMap(DeviceBoundSession.challenge("session-a", NOW), (challenge) =>
          DeviceBoundSession.verifyProof(dbscProof(signer, challenge, "header"), {
            sessionId: "session-a",
            storedKey: Option.some(stored.jwk),
            now: NOW,
          }).pipe(Effect.result),
        );
      expect((yield* run(proof(stored)))._tag).toBe("Success");
      expect((yield* run(proof(attacker)))._tag).toBe("Failure");
    }),
  );
});
