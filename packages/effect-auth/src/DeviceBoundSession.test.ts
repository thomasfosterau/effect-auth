import { describe, expect, it } from "vite-plus/test";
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
) => Effect.runPromise(effect.pipe(Effect.provide(Layer.merge(secret, PlatformCrypto.layer))));

const NOW = 1_700_000_000_000;

describe("DeviceBoundSession", () => {
  it("accepts a bound cookie for its session until it expires", async () => {
    const value = await run(DeviceBoundSession.boundCookieValue("session-a", NOW + 1_000));
    expect(await run(DeviceBoundSession.verifyBoundCookie(value, NOW))).toEqual(
      Option.some("session-a"),
    );
    expect(await run(DeviceBoundSession.verifyBoundCookie(value, NOW + 1_000))).toEqual(
      Option.none(),
    );
  });

  it("refuses a bound cookie renamed to another session or given a later expiry", async () => {
    const value = await run(DeviceBoundSession.boundCookieValue("session-a", NOW + 1_000));
    const [, expiresAt, mac] = value.split(".");
    const verdicts = await Promise.all(
      [`session-b.${expiresAt}.${mac}`, `session-a.${NOW + 9_000}.${mac}`].map((forged) =>
        run(DeviceBoundSession.verifyBoundCookie(forged, NOW)),
      ),
    );
    expect(verdicts).toEqual([Option.none(), Option.none()]);
  });

  it("accepts a challenge for its session only, and only for five minutes", async () => {
    const challenge = await run(DeviceBoundSession.challenge("session-a", NOW));
    const at = (now: number, sessionId = "session-a") =>
      run(DeviceBoundSession.verifyChallenge(challenge, sessionId, now));
    expect(await at(NOW + DeviceBoundSession.CHALLENGE_TTL_MS)).toEqual(Option.some(NOW));
    expect(await at(NOW + DeviceBoundSession.CHALLENGE_TTL_MS + 1)).toEqual(Option.none());
    expect(await at(NOW - 1)).toEqual(Option.none());
    expect(await at(NOW, "session-b")).toEqual(Option.none());
  });

  it("still accepts what the previous root secret signed", async () => {
    const value = await run(
      DeviceBoundSession.boundCookieValue("session-a", NOW + 1_000),
      RootSecret.layer(OLD_SECRET),
    );
    const rotated = RootSecret.layer(NEW_SECRET, { previous: [OLD_SECRET] });
    expect(await run(DeviceBoundSession.verifyBoundCookie(value, NOW), rotated)).toEqual(
      Option.some("session-a"),
    );
    expect(await run(DeviceBoundSession.verifyBoundCookie(value, NOW))).toEqual(Option.none());
  });

  it("checks a refresh proof against the stored key, not one the proof names", async () => {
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
    expect((await run(proof(stored)))._tag).toBe("Success");
    expect((await run(proof(attacker)))._tag).toBe("Failure");
  });
});
