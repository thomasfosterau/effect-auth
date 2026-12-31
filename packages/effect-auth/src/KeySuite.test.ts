import { createHmac, hkdfSync } from "node:crypto";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import type * as Cipher from "./Cipher.ts";
import * as CryptoProfile from "./CryptoProfile.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { pbkdf2Hasher } from "./password/Password.ts";
import { pepperedHasher } from "./password/Pepper.ts";
import {
  keySets,
  pepperHasher,
  pepperMatcher,
  type Purpose,
  RootSecret,
  sealerFor,
} from "./RootSecret.ts";
import { testRootSecret } from "./testing/RootSecret.ts";
import { expectFailTag } from "./testing/ResultAssertions.ts";
import { testCryptoLayer, testKey } from "./testing/TestCrypto.ts";

const run = <A, E>(effect: Effect.Effect<A, E, PlatformCrypto.Services | RootSecret>) =>
  effect.pipe(Effect.provide(testCryptoLayer));

const cnsa2 = <A, E, R>(self: Effect.Effect<A, E, R>) =>
  Effect.provideService(self, CryptoProfile.CryptoProfile, "cnsa2");

/** The HKDF-SHA384 key `RootSecret.layer` derives for `purpose` from the test secret. */
const sha384Key = (purpose: Purpose): Uint8Array =>
  new Uint8Array(
    hkdfSync("sha384", testRootSecret, new Uint8Array(0), `effect-auth/${purpose}/v2`, 32),
  );

/** `openWithStatus`, which the root secret's sealers always have. */
const openWithStatus = (sealer: Cipher.SecretSealer, stored: string) =>
  sealer.openWithStatus === undefined
    ? Effect.die("the sealer reports no status")
    : sealer.openWithStatus(stored, "user-1");

describe("the cnsa2 key suite", () => {
  it.effect("derives each purpose's key with HKDF-SHA384 under info v2", () =>
    Effect.gen(function* () {
      const [first, second] = yield* run(cnsa2(keySets("otp-pepper")));
      expect(first.suite).toBe("sha384");
      expect(yield* first.key).toEqual(sha384Key("otp-pepper"));
      expect(second?.suite).toBe("sha256");
      expect(yield* second?.key ?? Effect.die("no key")).toEqual(testKey("otp-pepper"));
      const classic = yield* run(keySets("otp-pepper"));
      expect(classic.map((set) => set.suite)).toEqual(["sha256"]);
    }),
  );

  it.effect("refuses cnsa2 over a root secret without SHA-384 keys", () =>
    Effect.gen(function* () {
      const bare = Layer.succeed(
        RootSecret,
        RootSecret.of({ key: (purpose) => Effect.succeed(testKey(purpose)) }),
      );
      const exit = yield* Effect.exit(
        cnsa2(sealerFor("totp-secret")).pipe(Effect.provide(bare), PlatformCrypto.provide),
      );
      expect(Exit.isFailure(exit) && String(exit.cause)).toMatch(/CryptoProfileError/);
    }),
  );

  it.effect("seals as v3. under cnsa2 and opens what either profile sealed", () =>
    Effect.gen(function* () {
      const result = yield* run(
        Effect.gen(function* () {
          const classic = yield* sealerFor("totp-secret");
          const strict = yield* cnsa2(sealerFor("totp-secret"));
          const classicSealed = yield* classic.seal("JBSWY3DPEHPK3PXP", "user-1");
          const cnsa2Sealed = yield* strict.seal("JBSWY3DPEHPK3PXP", "user-1");

          return {
            classicSealed,
            cnsa2Sealed,
            byCnsa2: yield* openWithStatus(strict, classicSealed),
            byClassic: yield* openWithStatus(classic, cnsa2Sealed),
            fresh: yield* openWithStatus(strict, cnsa2Sealed),
          };
        }),
      );
      expect(result.classicSealed.startsWith("v2.")).toBe(true);
      expect(result.cnsa2Sealed.startsWith("v3.")).toBe(true);
      // A value sealed under the other suite opens, and is stale so the next write moves it.
      expect(result.byCnsa2).toEqual({ plaintext: "JBSWY3DPEHPK3PXP", stale: true });
      expect(result.byClassic).toEqual({ plaintext: "JBSWY3DPEHPK3PXP", stale: true });
      expect(result.fresh).toEqual({ plaintext: "JBSWY3DPEHPK3PXP", stale: false });
    }),
  );

  it.effect("refuses a v3. value relabelled v2.", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.gen(function* () {
          const strict = yield* cnsa2(sealerFor("totp-secret"));
          const sealed = yield* strict.seal("JBSWY3DPEHPK3PXP", "user-1");
          return yield* strict.open(`v2.${sealed.slice(3)}`, "user-1");
        }).pipe(Effect.provide(testCryptoLayer)),
      );
      expectFailTag(exit, "AuthError");
    }),
  );

  it.effect(
    "peppers a short secret with HMAC-SHA384, and still matches the HMAC-SHA256 digests",
    () =>
      Effect.gen(function* () {
        const result = yield* run(
          Effect.gen(function* () {
            const written = yield* (yield* cnsa2(pepperHasher))("123456");
            const legacy = yield* (yield* pepperHasher)("123456");

            return {
              written,
              legacy,
              byCnsa2: yield* (yield* cnsa2(pepperMatcher))("123456", legacy),
              byClassic: yield* (yield* pepperMatcher)("123456", written),
            };
          }),
        );
        expect(result.written).toBe(
          `sha384:${createHmac("sha384", sha384Key("otp-pepper")).update("123456").digest("hex")}`,
        );
        expect(result.byCnsa2).toBe(true);
        // The default profile reads only the digests it writes.
        expect(result.byClassic).toBe(false);
        expect(result.legacy).toHaveLength(64);
      }),
  );

  it.effect(
    "peppers passwords as pepper-v2 under cnsa2, either profile verifying both and asking to rehash",
    () =>
      Effect.gen(function* () {
        const inner = pbkdf2Hasher({ iterations: 1000 });
        const result = yield* run(
          Effect.gen(function* () {
            const classic = yield* pepperedHasher(inner);
            const strict = yield* cnsa2(pepperedHasher(inner));
            const v1 = (yield* classic.hash("correct horse battery")).hash;
            const v2 = (yield* strict.hash("correct horse battery")).hash;

            return {
              v1,
              v2,
              v1ByCnsa2: yield* strict.verify("correct horse battery", v1),
              v2ByClassic: yield* classic.verify("correct horse battery", v2),
              wrong: yield* strict.verify("wrong horse battery", v2),
              rehashV1: strict.needsRehash !== undefined ? yield* strict.needsRehash(v1) : false,
              rehashV2: strict.needsRehash !== undefined ? yield* strict.needsRehash(v2) : false,
              classicRehashV2:
                classic.needsRehash !== undefined ? yield* classic.needsRehash(v2) : false,
            };
          }),
        );
        expect(result.v1).toMatch(/^\$pepper-v1\$[0-9a-f]{8}\$/);
        expect(result.v2).toMatch(/^\$pepper-v2\$[0-9a-f]{8}\$/);
        expect(result.v1ByCnsa2).toBe(true);
        expect(result.v2ByClassic).toBe(true);
        expect(result.wrong).toBe(false);
        expect(result.rehashV1).toBe(true);
        expect(result.rehashV2).toBe(false);
        expect(result.classicRehashV2).toBe(true);
      }),
  );

  it.effect("refuses a pepper-v2 hash naming a SHA-256 key's id", () =>
    Effect.gen(function* () {
      const inner = pbkdf2Hasher({ iterations: 1000 });
      const verified = yield* run(
        Effect.gen(function* () {
          const classic = yield* pepperedHasher(inner);
          const strict = yield* cnsa2(pepperedHasher(inner));
          const v1 = (yield* classic.hash("correct horse battery")).hash;
          return yield* Effect.option(
            strict.verify("correct horse battery", v1.replace("$pepper-v1$", "$pepper-v2$")),
          );
        }),
      );
      expect(Option.getOrElse(verified, () => false)).toBe(false);
    }),
  );
});
